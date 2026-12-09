package net.uiam.authn.service.impl

import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.authn.domain.event.SessionRenewedEvent
import net.uiam.authn.domain.resp.AuthTokenResp
import net.uiam.core.exception.throwError
import net.uiam.authn.service.ITokenService
import net.uiam.protocol.oidc.service.IActiveTokenService
import org.slf4j.LoggerFactory
import org.springframework.context.ApplicationEventPublisher
import org.springframework.web.context.request.RequestContextHolder
import org.springframework.web.context.request.ServletRequestAttributes
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken
import org.springframework.security.core.Authentication
import org.springframework.security.core.authority.SimpleGrantedAuthority
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.core.ClientAuthenticationMethod
import org.springframework.security.oauth2.core.OAuth2AccessToken
import org.springframework.security.oauth2.core.OAuth2RefreshToken
import org.springframework.security.oauth2.core.oidc.OidcScopes
import org.springframework.security.oauth2.core.oidc.endpoint.OidcParameterNames
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository
import org.springframework.security.oauth2.server.authorization.context.AuthorizationServerContext
import org.springframework.security.oauth2.server.authorization.context.AuthorizationServerContextHolder
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings
import org.springframework.security.oauth2.server.authorization.token.DefaultOAuth2TokenContext
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenGenerator
import org.springframework.stereotype.Service
import java.time.Instant
import java.util.Objects

/**
 * Token 服务实现
 *
 * 负责生成 OAuth2/OIDC Token，用于社交登录等场景
 *
 * @author UIAM Team
 */
@Service
open class TokenServiceImpl(
    private val registeredClientRepository: RegisteredClientRepository,
    private val authorizationService: OAuth2AuthorizationService,
    private val tokenGenerator: OAuth2TokenGenerator<*>,
    private val activeTokenService: IActiveTokenService,
    private val authorizationServerSettings: AuthorizationServerSettings,
    // 018：refresh 前校验主体状态——禁用成员不得借 refresh 链续命（此前只查 token 本身有效性）
    private val membershipStatusGuard: net.uiam.core.service.security.MembershipStatusGuard? = null,
    // 005：刷新时拉黑旧 access jti（blacklistOnRefresh 半接线补全）；可空以便裁剪部署与单测构造
    private val tokenBlacklistService: net.uiam.authn.service.ITokenBlacklistService? = null,
    // P16 post-login ITDR：续期成功发布 SessionRenewedEvent，audit 侧喂风险画像引擎
    private val membershipRepository: net.uiam.core.repository.MembershipRepository? = null,
    private val eventPublisher: ApplicationEventPublisher? = null
) : ITokenService {

    private val logger = LoggerFactory.getLogger(TokenServiceImpl::class.java)

    /** 从 JWT 解 membership id（不验签——值来自自家存储的授权记录），非 JWT/无 claim 返回 null */
    private fun parseMembershipIdFromJwt(tokenValue: String): Long? = runCatching {
        val claims = com.nimbusds.jwt.JWTParser.parse(tokenValue).jwtClaimsSet
        val raw = claims.getClaim("membership_id") ?: claims.getClaim("user_id")
        raw?.toString()?.toLongOrNull()
    }.getOrNull()

    private fun currentClientIp(): String? =
        (RequestContextHolder.getRequestAttributes() as? ServletRequestAttributes)?.request?.remoteAddr

    private fun currentUserAgent(): String? =
        (RequestContextHolder.getRequestAttributes() as? ServletRequestAttributes)?.request?.getHeader("User-Agent")

    companion object {
        /** 社交登录默认客户端ID */
        private const val DEFAULT_SOCIAL_CLIENT_ID = "social-client"

        /** 默认 Token 有效期（秒） */
        private const val DEFAULT_TOKEN_EXPIRES_IN = 7200L
    }

    override fun generateToken(
        userId: Long,
        username: String,
        tenantCode: String?,
        tenantId: Long?,
        tenantName: String?,
        clientId: String?,
        scopes: Set<String>?,
        extraClaims: Map<String, String>?
    ): AuthTokenResp {
        logger.info("Generating token for user: {}, tenantId: {}, tenantCode: {}", username, tenantId, tenantCode)

        // 1. 获取注册客户端
        val actualClientId = clientId ?: DEFAULT_SOCIAL_CLIENT_ID
        val registeredClient = registeredClientRepository.findByClientId(actualClientId)
            ?: throwError(ErrorCodeEnum.CLIENT_NOT_FOUND, "Client not found: $actualClientId")

        // 2. 创建客户端认证
        val clientPrincipal = createClientPrincipal(registeredClient)

        // 3. 创建用户认证（包含租户信息）
        val userAuthentication = createUserAuthentication(userId, username, tenantId, tenantCode, tenantName, extraClaims)

        // 4. 确定授权范围
        val authorizedScopes = scopes ?: registeredClient.scopes

        // 5. 生成 Access Token
        val accessToken = generateAccessToken(registeredClient, clientPrincipal, userAuthentication, authorizedScopes)

        // 6. 生成 Refresh Token（如果客户端支持）
        val refreshToken = if (registeredClient.authorizationGrantTypes.contains(AuthorizationGrantType.REFRESH_TOKEN)) {
            generateRefreshToken(registeredClient, clientPrincipal, userAuthentication, authorizedScopes)
        } else null

        // 7. 生成 ID Token（如果请求了 openid scope）
        // 注意：直接登录流程没有 OAuth2AuthorizationRequest，ID Token 生成可能失败
        val idToken = if (authorizedScopes.contains(OidcScopes.OPENID)) {
            try {
                generateIdToken(registeredClient, clientPrincipal, userAuthentication, authorizedScopes)
            } catch (e: Exception) {
                logger.warn("ID Token generation skipped for direct login: ${e.message}")
                null
            }
        } else null

        // 8. 管理活跃 token（单设备登录，使用 tenantCode 进行 Redis 管理）
        if (tenantCode != null) {
            manageActiveToken(accessToken, userId, tenantCode)
        }

        // 9. 保存授权记录
        saveAuthorization(
            registeredClient,
            userAuthentication,
            authorizedScopes,
            accessToken,
            refreshToken,
            idToken
        )

        logger.info(
            "Token generated successfully: userId={}, tenantId={}, tenantCode={}, clientId={}",
            userId, tenantId, tenantCode, actualClientId
        )

        return AuthTokenResp(
            accessToken = accessToken.tokenValue,
            tokenType = accessToken.tokenType.value,
            expiresIn = accessToken.expiresAt?.epochSecond?.minus(Instant.now().epochSecond) ?: DEFAULT_TOKEN_EXPIRES_IN,
            refreshToken = refreshToken?.tokenValue,
            idToken = idToken?.tokenValue,
            scope = authorizedScopes.joinToString(" ")
        )
    }

    /**
     * 创建客户端认证
     */
    private fun createClientPrincipal(registeredClient: RegisteredClient): Authentication {
        return OAuth2ClientAuthenticationToken(
            registeredClient,
            ClientAuthenticationMethod.NONE,
            null
        ).apply { isAuthenticated = true }
    }

    /**
     * 创建用户认证
     *
     * 将租户和空间信息放入 Authentication.details 中，供JWT生成器使用
     * 空间信息从 RequestContext 获取（由 SpaceContextFilter 设置）
     */
    private fun createUserAuthentication(
        userId: Long,
        username: String,
        tenantId: Long? = null,
        tenantCode: String? = null,
        tenantName: String? = null,
        extraClaims: Map<String, String>? = null
    ): Authentication {
        val detailsMap = mutableMapOf<String, Any>(
            "user_id" to userId
        )

        // 添加租户信息到details（用于JWT生成，全部转换为String）
        if (tenantId != null) {
            detailsMap["tenant_id"] = tenantId.toString()
        }
        if (tenantCode != null) {
            detailsMap["tenant_code"] = tenantCode
        }
        if (tenantName != null) {
            detailsMap["tenant_name"] = tenantName
        }

        // 附加 claims（P1-3 社交登录：openid/unionid/identity_uuid，key 即 claim 名）
        extraClaims?.forEach { (claim, value) -> detailsMap[claim] = value }

        // 添加空间信息到details（从 RequestContext 获取）
        try {
            val ctx = net.uiam.core.context.RequestContext.getSnapshot()
            val ctxSpaceId = ctx.spaceId
            val ctxSpaceTier = ctx.spaceTier
            val ctxSpaceCode = ctx.spaceCode
            if (ctxSpaceId != null) {
                detailsMap["space_id"] = ctxSpaceId.toString()
            }
            if (ctxSpaceTier != null) {
                detailsMap["tier"] = ctxSpaceTier
            }
            if (ctxSpaceCode != null) {
                detailsMap["space_code"] = ctxSpaceCode
            }
        } catch (e: Exception) {
            // RequestContext 可能未设置，忽略
        }

        return UsernamePasswordAuthenticationToken(
            username,
            null,
            listOf(SimpleGrantedAuthority("ROLE_USER"))
        ).apply {
            details = detailsMap
        }
    }

    /**
     * 生成 Access Token
     */
    private fun generateAccessToken(
        registeredClient: RegisteredClient,
        clientPrincipal: Authentication,
        userAuthentication: Authentication,
        authorizedScopes: Set<String>
    ): OAuth2AccessToken {
        val tokenContext = createTokenContext(
            registeredClient,
            clientPrincipal,
            userAuthentication,
            authorizedScopes,
            OAuth2TokenType.ACCESS_TOKEN
        )

        val generatedToken = tokenGenerator.generate(tokenContext)
            ?: throw IllegalStateException("Failed to generate access token")

        return if (generatedToken is Jwt) {
            OAuth2AccessToken(
                OAuth2AccessToken.TokenType.BEARER,
                generatedToken.tokenValue,
                generatedToken.issuedAt,
                generatedToken.expiresAt,
                tokenContext.authorizedScopes
            )
        } else {
            throw IllegalStateException("Generated token is not a JWT")
        }
    }

    /**
     * 生成 Refresh Token
     */
    private fun generateRefreshToken(
        registeredClient: RegisteredClient,
        clientPrincipal: Authentication,
        userAuthentication: Authentication,
        authorizedScopes: Set<String>
    ): OAuth2RefreshToken {
        val tokenContext = createTokenContext(
            registeredClient,
            clientPrincipal,
            userAuthentication,
            authorizedScopes,
            OAuth2TokenType.REFRESH_TOKEN
        )

        val generatedToken = tokenGenerator.generate(tokenContext)
            ?: throw IllegalStateException("Failed to generate refresh token")

        return OAuth2RefreshToken(
            generatedToken.tokenValue,
            generatedToken.issuedAt,
            generatedToken.expiresAt
        )
    }

    /**
     * 生成 ID Token
     *
     * 返回完整 [Jwt]（含 claims）：保存授权记录时需要把真实 claims 连同
     * CLAIMS_METADATA_NAME 写进 token metadata，否则回读时无法重建
     * OidcIdToken（其构造器断言 claims 非空）。
     */
    private fun generateIdToken(
        registeredClient: RegisteredClient,
        clientPrincipal: Authentication,
        userAuthentication: Authentication,
        authorizedScopes: Set<String>
    ): Jwt? {
        val tokenContext = createTokenContext(
            registeredClient,
            clientPrincipal,
            userAuthentication,
            authorizedScopes,
            OAuth2TokenType(OidcParameterNames.ID_TOKEN)
        )

        val generatedToken = tokenGenerator.generate(tokenContext)
        return generatedToken as? Jwt
    }

    /**
     * 创建 Token 上下文
     */
    private fun createTokenContext(
        registeredClient: RegisteredClient,
        clientPrincipal: Authentication,
        principal: Authentication,
        authorizedScopes: Set<String>,
        tokenType: OAuth2TokenType
    ): DefaultOAuth2TokenContext {
        // 提前缓存所需的值，避免在匿名对象中访问 Spring 代理 bean 导致的递归问题
        val issuer = authorizationServerSettings.issuer.orEmpty()
        val settings = authorizationServerSettings

        // 尝试从 ThreadLocal 获取 AuthorizationServerContext
        // 直接登录流程不经过 OAuth2 Authorization Server 的标准流程，可能没有设置上下文
        // 使用 Objects.requireNonNullElse 来正确处理 Spring Security 的 @Nullable 返回类型
        val serverContext: AuthorizationServerContext = Objects.requireNonNullElse(
            AuthorizationServerContextHolder.getContext(),
            object : AuthorizationServerContext {
                override fun getIssuer(): String = issuer
                override fun getAuthorizationServerSettings(): AuthorizationServerSettings = settings
            }
        )

        // 创建授权类型（密码模式登录使用 OAuth2.0 password grant type）
        val authorizationGrantType = AuthorizationGrantType("password")

        // 构建 OAuth2Authorization 对象
        // 注意：JwtGenerator 需要 getAuthorization() 返回 OAuth2Authorization 对象
        // 直接登录流程不构造 OAuth2AuthorizationRequest，因此不支持 ID Token 生成
        val authorization = OAuth2Authorization.withRegisteredClient(registeredClient)
            .principalName(principal.name)
            .authorizationGrantType(authorizationGrantType)
            .authorizedScopes(authorizedScopes)
            .attribute(Authentication::class.java.name, principal)
            .build()

        return DefaultOAuth2TokenContext.builder()
            .registeredClient(registeredClient)
            .principal(principal)
            .authorizationServerContext(serverContext)
            .authorizedScopes(authorizedScopes)
            .tokenType(tokenType)
            .authorizationGrantType(authorizationGrantType)
            .authorization(authorization)  // JwtGenerator 需要 OAuth2Authorization 对象
            .authorizationGrant(principal)  // OAuth2RefreshTokenGenerator 需要 Authentication 对象
            .build()
    }

    /**
     * 管理活跃 Token（单设备登录）
     */
    private fun manageActiveToken(accessToken: OAuth2AccessToken, userId: Long, tenantCode: String) {
        // 从 Access Token 中提取 jti
        // 注意：这里需要假设 tokenGenerator 生成的是 JWT 格式的 token
        // 实际的 jti 需要从 JWT claims 中提取
        try {
            val ttl = accessToken.expiresAt?.epochSecond?.minus(Instant.now().epochSecond) ?: 3600L

            // 生成一个简单的 jti（实际应该从 JWT claims 中获取）
            val jti = accessToken.tokenValue.take(64)

            activeTokenService.saveActiveToken(
                userId,
                tenantCode,
                jti,
                ttl
            )
        } catch (ex: Exception) {
            logger.warn("Failed to manage active token for user $userId: ${ex.message}")
        }
    }

    /**
     * 保存授权记录
     */
    private fun saveAuthorization(
        registeredClient: RegisteredClient,
        userAuthentication: Authentication,
        authorizedScopes: Set<String>,
        accessToken: OAuth2AccessToken,
        refreshToken: OAuth2RefreshToken?,
        idToken: Jwt?
    ) {
        val authorizationBuilder = OAuth2Authorization.withRegisteredClient(registeredClient)
            .principalName(userAuthentication.name)
            .authorizationGrantType(
                AuthorizationGrantType("password")
            )
            .authorizedScopes(authorizedScopes)
            .attribute(Authentication::class.java.name, userAuthentication)
            .accessToken(accessToken)

        if (refreshToken != null) {
            authorizationBuilder.refreshToken(refreshToken)
        }

        if (idToken != null) {
            authorizationBuilder.token(
                org.springframework.security.oauth2.core.oidc.OidcIdToken.withTokenValue(idToken.tokenValue)
                    .issuedAt(idToken.issuedAt ?: Instant.now())
                    .expiresAt(idToken.expiresAt ?: Instant.now().plusSeconds(DEFAULT_TOKEN_EXPIRES_IN))
                    .claims { it.putAll(idToken.claims) }
                    .build()
            ) { metadata ->
                // SAS 7 的 Builder.token(token, consumer) 不再自动附带 claims metadata，
                // 必须显式写入，否则持久化后回读重建 OidcIdToken 时 claims 为空
                metadata[OAuth2Authorization.Token.CLAIMS_METADATA_NAME] = idToken.claims
                metadata.put("invalidated", false)
            }
        }

        val authorization = authorizationBuilder.build()
        authorizationService.save(authorization)
    }

    /**
     * 刷新 Token
     *
     * @param refreshToken 刷新令牌
     * @return 新的 Token 响应
     */
    override fun refreshToken(refreshToken: String): AuthTokenResp {
        logger.info("Refreshing token")

        // 1. 通过 refresh token 查找授权记录
        val authorization = authorizationService.findByToken(
            refreshToken,
            OAuth2TokenType.REFRESH_TOKEN
        ) ?: throwError(
            ErrorCodeEnum.REFRESH_TOKEN_INVALID,
            "Refresh token 无效或不存在"
        )

        logger.debug("Found authorization for token refresh: authorizationId={}", authorization.id)

        // 2. 验证 refresh token 存在
        val currentRefreshToken = authorization.refreshToken
        if (currentRefreshToken == null) {
            throwError(
                ErrorCodeEnum.REFRESH_TOKEN_INVALID,
                "Refresh token 不存在"
            )
        }

        // 3. 验证 refresh token 未被撤销
        // 注意：过期检查由 Spring Security authorizationService 处理
        // 过期的 token 不会被 findByToken 返回
        if (authorization.getAttributes()?.get("invalidated") == true) {
            throwError(
                ErrorCodeEnum.REFRESH_TOKEN_INVALID,
                "Refresh token 已被撤销"
            )
        }

        // 3.5 主体状态校验（018）：禁用/离职成员的 refresh 链就地掐断。
        // 从旧 access token 解 membership_id（人类=user_id、机器=SA membership），
        // 守卫查状态（Redis 60s 缓存）——不可用按 invalid_grant 语义拒绝。
        // 解析结果供 8.5 续期事件复用
        val refreshMembershipId = authorization.accessToken?.token?.tokenValue
            ?.let { parseMembershipIdFromJwt(it) }
        if (membershipStatusGuard != null && refreshMembershipId != null) {
            try {
                membershipStatusGuard.requireActive(refreshMembershipId)
            } catch (e: net.uiam.core.service.security.MembershipSuspendedException) {
                logger.info("Refresh rejected: membership {} suspended", refreshMembershipId)
                throwError(ErrorCodeEnum.REFRESH_TOKEN_INVALID, "主体已禁用，刷新令牌不可用")
            }
        }

        // 3.6 拉黑旧 access token（005）：消除刷新后的"并发双活窗口"——
        // 不拉黑则旧 access 在剩余 TTL 内仍可用（blacklistOnRefresh 此前定义了但零调用方）。
        // 拉黑失败不阻断刷新（降级为旧行为），只告警
        authorization.accessToken?.token?.tokenValue?.let { oldAccessValue ->
            runCatching {
                val oldClaims = com.nimbusds.jwt.JWTParser.parse(oldAccessValue).jwtClaimsSet
                val oldJti = oldClaims.getClaim("jti")?.toString()
                val oldExpiresAt = oldClaims.expirationTime?.toInstant()
                if (oldJti != null) {
                    val ttl = oldExpiresAt
                        ?.let { java.time.Duration.between(java.time.Instant.now(), it) }
                        ?.takeIf { !it.isNegative && !it.isZero }
                    tokenBlacklistService?.blacklistOnRefresh(oldJti, ttl)
                }
            }.onFailure {
                logger.warn("Failed to blacklist old access token on refresh: authorizationId={}", authorization.id, it)
            }
        }

        // 4. 获取注册客户端和授权信息
        // authorization.registeredClientId 存的是客户端记录 ID（withRegisteredClient 落库即
        // registeredClient.id），不是 client_id 字符串——按 ID 解析，clientId 查找仅作兜底
        val registeredClient = registeredClientRepository.findById(authorization.registeredClientId)
            ?: registeredClientRepository.findByClientId(authorization.registeredClientId)
            ?: throwError(
                ErrorCodeEnum.CLIENT_NOT_FOUND,
                "客户端不存在"
            )

        val clientPrincipal = createClientPrincipal(registeredClient)
        // 显式标注类型：getAttribute 是裸泛型 <T>，不标注会被推断成 Void 导致 ClassCastException
        val userAuthentication: Authentication =
            authorization.getAttribute(Authentication::class.java.name)
                ?: throwError(
                    ErrorCodeEnum.AUTHENTICATION_FAILED,
                    "用户认证信息不存在"
                )

        val authorizedScopes = authorization.authorizedScopes

        // 5. 生成新的 Access Token
        val newAccessToken = generateAccessToken(
            registeredClient,
            clientPrincipal,
            userAuthentication,
            authorizedScopes
        )

        // 6. 生成新的 Refresh Token
        val newRefreshToken = if (registeredClient.authorizationGrantTypes.contains(
                org.springframework.security.oauth2.core.AuthorizationGrantType.REFRESH_TOKEN
            )
        ) {
            generateRefreshToken(
                registeredClient,
                clientPrincipal,
                userAuthentication,
                authorizedScopes
            )
        } else null

        // 7. 生成新的 ID Token（如果请求了 openid scope）
        val idToken = if (authorizedScopes.contains(OidcScopes.OPENID)) {
            generateIdToken(
                registeredClient,
                clientPrincipal,
                userAuthentication,
                authorizedScopes
            )
        } else null

        // 8. 创建新的授权记录（撤销旧 token）
        val updatedAuthorizationBuilder = OAuth2Authorization.from(authorization)
            .token(newAccessToken)

        if (newRefreshToken != null) {
            updatedAuthorizationBuilder.refreshToken(newRefreshToken)
        }

        if (idToken != null) {
            updatedAuthorizationBuilder.token(
                org.springframework.security.oauth2.core.oidc.OidcIdToken.withTokenValue(idToken.tokenValue)
                    .issuedAt(idToken.issuedAt ?: Instant.now())
                    .expiresAt(idToken.expiresAt ?: Instant.now().plusSeconds(DEFAULT_TOKEN_EXPIRES_IN))
                    .claims { it.putAll(idToken.claims) }
                    .build()
            ) { metadata ->
                metadata[OAuth2Authorization.Token.CLAIMS_METADATA_NAME] = idToken.claims
                metadata.put("invalidated", false)
            }
        }

        val updatedAuthorization = updatedAuthorizationBuilder.build()
        authorizationService.save(updatedAuthorization)

        // 8.5 会话续期事件（P16 post-login ITDR）：人类成员（非 SA membership）续期成功后
        // 发布，audit 侧风险画像引擎拿续期 IP/UA 对登录基线评估——token 被盗用后攻击者
        // 凭 refresh 链续命，新 IP 续期是经典盗用信号。查询/发布失败只降级为不评分
        if (refreshMembershipId != null) {
            runCatching {
                val membership = membershipRepository?.findMembershipById(refreshMembershipId)
                // 仅人类成员（SA membership 带 applicationId，不进员工画像）
                if (membership != null && membership.applicationId == null) {
                    eventPublisher?.publishEvent(
                        SessionRenewedEvent(
                            username = membership.username,
                            tenantId = membership.tenantId,
                            membershipId = refreshMembershipId,
                            clientIp = currentClientIp(),
                            userAgent = currentUserAgent()
                        )
                    )
                }
            }.onFailure {
                logger.warn("Failed to publish session renewed event: membershipId={}", refreshMembershipId, it)
            }
        }

        logger.info(
            "Token refreshed successfully: authorizationId={}, clientId={}",
            authorization.id, registeredClient.clientId
        )

        return AuthTokenResp(
            accessToken = newAccessToken.tokenValue,
            tokenType = newAccessToken.tokenType.value,
            expiresIn = newAccessToken.expiresAt?.epochSecond?.minus(Instant.now().epochSecond)
                ?: DEFAULT_TOKEN_EXPIRES_IN,
            refreshToken = newRefreshToken?.tokenValue,
            idToken = idToken?.tokenValue,
            scope = authorizedScopes.joinToString(" ")
        )
    }
}
