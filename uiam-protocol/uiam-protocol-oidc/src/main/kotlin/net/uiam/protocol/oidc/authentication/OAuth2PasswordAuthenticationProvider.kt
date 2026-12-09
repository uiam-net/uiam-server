package net.uiam.protocol.oidc.authentication

import net.uiam.authn.domain.UiamUserDetails
import net.uiam.protocol.oidc.service.IActiveTokenService
import org.slf4j.LoggerFactory
import tech.zhenbei.unilibs.rest.problem.ProblemException
import org.springframework.context.annotation.Lazy
import org.springframework.security.authentication.AuthenticationProvider
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken
import org.springframework.security.core.Authentication
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.core.userdetails.UserDetails
import org.springframework.security.core.userdetails.UserDetailsService
import org.springframework.security.core.userdetails.UsernameNotFoundException
import org.springframework.security.crypto.password.PasswordEncoder
import org.springframework.security.oauth2.core.*
import org.springframework.security.oauth2.core.oidc.OidcIdToken
import org.springframework.security.oauth2.core.oidc.OidcScopes
import org.springframework.security.oauth2.core.oidc.endpoint.OidcParameterNames
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AccessTokenAuthenticationToken
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository
import org.springframework.security.oauth2.server.authorization.context.AuthorizationServerContextHolder
import org.springframework.security.oauth2.server.authorization.token.DefaultOAuth2TokenContext
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenGenerator
import java.security.Principal
import java.time.Instant

/**
 * OAuth2 密码授权模式认证提供者
 *
 * 处理 OAuth2PasswordAuthenticationToken 的认证逻辑:
 * 1. 验证客户端
 * 2. 验证用户名密码
 * 3. 生成 Access Token 和 Refresh Token
 * 4. 保存授权记录
 * 5. 管理活跃 token（单设备登录）
 *
 * @author UIAM Team
 */
class OAuth2PasswordAuthenticationProvider(
    @Lazy private val userDetailsService: UserDetailsService,
    @Lazy private val passwordEncoder: PasswordEncoder,
    @Lazy private val authorizationService: OAuth2AuthorizationService,
    @Lazy private val tokenGenerator: OAuth2TokenGenerator<*>,
    @Lazy private val registeredClientRepository: RegisteredClientRepository,
    @Lazy private val activeTokenService: IActiveTokenService,
    @Lazy private val tenantService: net.uiam.core.service.system.ITenantService,
    @Lazy private val loginAttemptTracker: net.uiam.authn.service.ILoginAttemptTracker,
    @Lazy private val credentialBaseService: net.uiam.authn.service.ICredentialBaseService
) : AuthenticationProvider {

    private val logger = LoggerFactory.getLogger(OAuth2PasswordAuthenticationProvider::class.java)

    private val PASSWORD_GRANT_TYPE = AuthorizationGrantType("password")

    /**
     * 认证方法 - 处理 OAuth2 Password Grant 认证流程
     *
     * 该方法是 OAuth2 密码授权模式的核心认证逻辑，执行以下步骤：
     *
     * 1. 客户端认证验证
     *    - 从认证对象中提取已认证的客户端信息
     *    - 验证客户端是否已注册且有效
     *    - 检查客户端是否支持 password 授权类型
     *
     * 2. 用户凭证验证
     *    - 使用用户名和密码创建 UsernamePasswordAuthenticationToken
     *    - 通过 AuthenticationManager 验证用户凭证
     *    - 如果验证失败，抛出 OAuth2AuthenticationException
     *
     * 3. 授权范围验证
     *    - 验证请求的 scopes 是否在客户端允许的范围内
     *    - 如果未指定 scopes，使用客户端默认的 scopes
     *
     * 4. Token 生成
     *    - 生成 Access Token（JWT 格式，包含 jti 和 user_id claims）
     *    - 生成 Refresh Token（如果客户端支持）
     *    - 生成 ID Token（如果请求了 openid scope）
     *
     * 5. 单设备登录实现
     *    - 从 JWT 中提取 jti（JWT ID）和 user_id
     *    - 调用 IActiveTokenService.saveActiveToken() 添加新的活跃 token
     *    - 该方法会自动清除该用户的所有旧 token，实现单设备登录
     *
     * 6. 授权记录保存
     *    - 创建 OAuth2Authorization 对象保存授权信息
     *    - 包含 Access Token、Refresh Token、ID Token 等信息
     *    - 保存到数据库（oauth2_authorization 表）
     *
     * 7. 返回认证结果
     *    - 返回 OAuth2AccessTokenAuthenticationToken 对象
     *    - 包含 Access Token、Refresh Token 和 ID Token
     *
     * @param authentication OAuth2PasswordAuthenticationToken 认证对象
     * @return OAuth2AccessTokenAuthenticationToken 包含生成的 tokens
     * @throws OAuth2AuthenticationException 认证失败时抛出
     *
     * 使用位置：
     * - 该类在 AuthorizationServerConfig.authorizationServerSecurityFilterChain() 中被注册
     * - 作为 authenticationProvider 传递给 OAuth2AuthorizationServerConfigurer
     * - 当客户端请求 /oidc/token 端点且 grant_type=password 时被调用
     *
     * 请求示例：
     * ```
     * POST /oidc/token
     * Authorization: Basic base64(client_id:client_secret)
     * Content-Type: application/x-www-form-urlencoded
     *
     * grant_type=password&username=admin&password=secret&scope=openid profile email
     * ```
     *
     * 响应示例：
     * ```json
     * {
     *   "access_token": "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9...",
     *   "refresh_token": "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9...",
     *   "id_token": "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9...",
     *   "token_type": "Bearer",
     *   "expires_in": 7200,
     *   "scope": "openid profile email"
     * }
     * ```
     */
    override fun authenticate(authentication: Authentication): Authentication {
        logger.debug("OAuth2PasswordAuthenticationProvider.authenticate() called")

        val passwordAuthentication = authentication as OAuth2PasswordAuthenticationToken
        logger.debug("username: {}, scopes: {}", passwordAuthentication.username, passwordAuthentication.scopes)

        // 提取租户代码（供后续使用）
        val tenantCode = passwordAuthentication.tenantCode
        val clientIp = passwordAuthentication.additionalParameters?.get("client_ip") as? String
        val lockKeys = buildLockKeys(passwordAuthentication.username, clientIp)

        // 1. 获取并验证客户端
        val clientPrincipal = getAuthenticatedClientElseThrowInvalidClient(passwordAuthentication)
        logger.debug("clientPrincipal: {}", clientPrincipal.name)

        val registeredClient = registeredClientRepository.findByClientId(clientPrincipal.name)
            ?: throw OAuth2AuthenticationException(OAuth2Error(OAuth2ErrorCodes.INVALID_CLIENT))

        // 验证客户端是否支持 password grant type
        if (!registeredClient.authorizationGrantTypes.contains(PASSWORD_GRANT_TYPE)) {
            throw OAuth2AuthenticationException(OAuth2Error(OAuth2ErrorCodes.UNAUTHORIZED_CLIENT))
        }

        // 2. 设置租户上下文（租户代码已提交但查不到 → 直接拒绝，绝不带着空租户上下文
        // 继续做无租户过滤的用户查询，否则跨租户同名 username 会串号）
        if (tenantCode != null) {
            val tenant = try {
                tenantService.getTenantByCode(tenantCode)
            } catch (e: Exception) {
                logger.error("Failed to resolve tenant: {}", tenantCode, e)
                null
            }
            if (tenant == null || tenant.internalId == null || tenant.status != 1) {
                throw OAuth2AuthenticationException(
                    OAuth2Error(OAuth2ErrorCodes.INVALID_GRANT, "Unknown or disabled tenant", null)
                )
            }
            val tenantInternalId = tenant.internalId!!
            net.uiam.core.context.RequestContext.setTenantId(tenantInternalId)
            net.uiam.core.context.RequestContext.setTenantCode(tenant.code ?: "")
            logger.debug("Tenant context set: id={}, code={}", tenantInternalId, tenant.code)
        }

        // 3. 防爆破：identifier + IP 双维度锁定检查（与 /v1/login 共享同一把 Redis 锁）
        lockKeys.forEach { key ->
            if (loginAttemptTracker.isLocked(key)) {
                // 072：错误描述带剩余锁定秒数，客户端可展示倒计时
                val remaining = runCatching { loginAttemptTracker.getRemainingLockTime(key) }.getOrDefault(0L)
                throw OAuth2AuthenticationException(
                    OAuth2Error(
                        OAuth2ErrorCodes.INVALID_GRANT,
                        "Account locked due to too many failed attempts; retry after ${remaining}s", null
                    )
                )
            }
        }

        // 4. 验证用户名密码
        val userAuthentication: Authentication
        try {
            logger.debug("Loading user for password grant: tenant={}", tenantCode)
            val userDetails: UserDetails = try {
                userDetailsService.loadUserByUsername(passwordAuthentication.username)
            } catch (ex: UsernameNotFoundException) {
                recordLoginFailure(lockKeys)
                throw ex
            }

            // D5：密码挂 membership、由 CredentialService 统一验证。CustomUserDetails.password
            // 恒为空串（014 对齐后的约定），passwordEncoder.matches 对它恒 false——直接比对着
            // 验证会让 password grant 永远 invalid_grant（运行时锚定 2026-09-08 实锤）。
            val membershipId = (userDetails as? UiamUserDetails)?.userId?.toLongOrNull()
            val matches = membershipId != null &&
                credentialBaseService.verifyPasswordForMembership(
                    membershipId, passwordAuthentication.password
                )
            if (!matches) {
                recordLoginFailure(lockKeys)
                throw OAuth2AuthenticationException(
                    OAuth2Error(OAuth2ErrorCodes.INVALID_GRANT, "Invalid username or password", null)
                )
            }

            userAuthentication = UsernamePasswordAuthenticationToken(
                userDetails,
                userDetails.password,
                userDetails.authorities
            )
        } catch (ex: UsernameNotFoundException) {
            throw OAuth2AuthenticationException(
                OAuth2Error(OAuth2ErrorCodes.INVALID_GRANT, "Invalid username or password", null),
                ex
            )
        } catch (ex: OAuth2AuthenticationException) {
            throw ex
        } catch (ex: ProblemException) {
            // 透传认证 503（identity_source_unreachable）经 verifyPasswordForMembership 原样上抛：
            // 本端点只讲 OAuth2 错误模型（RFC 6749 §5.2，无 5xx 业务态），SAS token 端点过滤器
            // 只渲染 OAuth2AuthenticationException，裸 ProblemException 交给外层又会被
            // TenantAwareAuthenticationProviderDecorator 折成 invalid_grant(detail)——故在此显式
            // 渲染 error=invalid_grant + error_description=稳定问题码（如 identity_source_unreachable），
            // 绝不折算为「用户名或密码错误」；该路径不经过 recordLoginFailure，不计防爆破失败。
            throw OAuth2AuthenticationException(
                OAuth2Error(OAuth2ErrorCodes.INVALID_GRANT, ex.code, null),
                ex
            )
        } catch (ex: Exception) {
            throw OAuth2AuthenticationException(
                OAuth2Error(OAuth2ErrorCodes.INVALID_GRANT, ex.message, null),
                ex
            )
        }

        // 密码验证通过：清空失败计数（identifier + IP 双维度）
        lockKeys.forEach { loginAttemptTracker.loginSucceeded(it) }

        // 3. 生成授权范围
        val authorizedScopes = validateAndGetAuthorizedScopes(
            passwordAuthentication.scopes,
            registeredClient
        )

        // 3.5 S091×008：RFC 8707 resource indicators——生成 token 前先落一份带 resource
        // 属性的授权记录骨架，token context 携带它，customizer 才能把 aud 绑到资源指示符
        val resourceIndicators = net.uiam.protocol.oidc.config.ResourceIndicators.parse(
            (passwordAuthentication.additionalParameters?.get(net.uiam.protocol.oidc.config.ResourceIndicators.REQUEST_PARAM) as? List<*>)
                ?.map { it.toString() }
                ?: emptyList()
        )
        val authorizationSkeleton = OAuth2Authorization.withRegisteredClient(registeredClient)
            .principalName(userAuthentication.name)
            .authorizationGrantType(PASSWORD_GRANT_TYPE)
            .attribute(Principal::class.java.name, userAuthentication)
            .apply {
                if (resourceIndicators.isNotEmpty()) {
                    attribute(net.uiam.protocol.oidc.config.ResourceIndicators.ATTR_RESOURCE, resourceIndicators)
                }
            }
            .build()

        // 4. 生成 Tokens
        val tokenContext = createTokenContext(
            registeredClient,
            clientPrincipal,
            userAuthentication,
            authorizedScopes,
            authorization = authorizationSkeleton
        )

        // 生成 Access Token
        val generatedAccessToken = tokenGenerator.generate(tokenContext)
            ?: throw OAuth2AuthenticationException(
                OAuth2Error(OAuth2ErrorCodes.SERVER_ERROR, "Failed to generate access token", null)
            )
        val accessToken = OAuth2AccessToken(
            OAuth2AccessToken.TokenType.BEARER,
            (generatedAccessToken as Jwt).tokenValue,
            generatedAccessToken.issuedAt,
            generatedAccessToken.expiresAt,
            tokenContext.authorizedScopes
        )

        // 生成 Refresh Token (如果客户端支持)
        var refreshToken: OAuth2RefreshToken? = null
        if (registeredClient.authorizationGrantTypes.contains(AuthorizationGrantType.REFRESH_TOKEN)) {
            val refreshTokenContext = createTokenContext(
                registeredClient,
                clientPrincipal,
                userAuthentication,
                authorizedScopes,
                tokenType = OAuth2TokenType.REFRESH_TOKEN,
                authorization = authorizationSkeleton
            )
            val generatedRefreshToken = tokenGenerator.generate(refreshTokenContext)
            if (generatedRefreshToken != null) {
                refreshToken = OAuth2RefreshToken(
                    generatedRefreshToken.tokenValue,
                    generatedRefreshToken.issuedAt,
                    generatedRefreshToken.expiresAt
                )
            }
        }

        // 生成 ID Token (如果请求了 openid scope)
        var idToken: OidcIdToken? = null
        if (authorizedScopes.contains(OidcScopes.OPENID)) {
            val idTokenContext = createTokenContext(
                registeredClient,
                clientPrincipal,
                userAuthentication,
                authorizedScopes,
                tokenType = OAuth2TokenType(OidcParameterNames.ID_TOKEN),
                authorization = authorizationSkeleton
            )
            val generatedIdToken = tokenGenerator.generate(idTokenContext)
            if (generatedIdToken is Jwt) {
                idToken = OidcIdToken(
                    generatedIdToken.tokenValue,
                    generatedIdToken.issuedAt,
                    generatedIdToken.expiresAt,
                    generatedIdToken.claims
                )
            }
        }

        // 5. 管理活跃 token（单设备登录）
        // 获取 JWT 中的 jti 和 user_id
        val tokenJti = generatedAccessToken.claims["jti"] as? String
        val userId = generatedAccessToken.claims["user_id"]?.toString()

        if (tokenJti != null && userId != null) {
            try {
                // 计算 token 的过期时间（秒）
                val ttl = accessToken.expiresAt?.epochSecond?.minus(Instant.now().epochSecond) ?: 3600L

                // 添加新的活跃 token，并清除该用户的所有旧 token（实现单设备登录）
                activeTokenService.saveActiveToken(userId.toLong(), tenantCode ?: "default", tokenJti, ttl)
            } catch (ex: Exception) {
                // 忽略活跃 token 管理的错误，不影响 token 生成
                // 这可能是由于 user_id 不是数字格式导致的
            }
        }

        // 6. 保存授权记录（resourceIndicators 见 3.5——真实授权记录同样携带 resource 属性，
        // refresh 换发时 SAS 从旧记录复制 attributes，绑定随之持久）
        val authorizationBuilder = OAuth2Authorization.withRegisteredClient(registeredClient)
            .principalName(userAuthentication.name)
            .authorizationGrantType(PASSWORD_GRANT_TYPE)
            .authorizedScopes(authorizedScopes)
            .attribute(Principal::class.java.name, userAuthentication)
        if (resourceIndicators.isNotEmpty()) {
            authorizationBuilder.attribute(net.uiam.protocol.oidc.config.ResourceIndicators.ATTR_RESOURCE, resourceIndicators)
        }

        if (generatedAccessToken is Jwt) {
            authorizationBuilder.token(accessToken) { metadata ->
                metadata[OAuth2Authorization.Token.CLAIMS_METADATA_NAME] = generatedAccessToken.claims
                metadata[OAuth2Authorization.Token.INVALIDATED_METADATA_NAME] = false
            }
        } else {
            authorizationBuilder.accessToken(accessToken)
        }

        if (refreshToken != null) {
            authorizationBuilder.refreshToken(refreshToken)
        }

        if (idToken != null) {
            authorizationBuilder.token(idToken) { metadata ->
                metadata[OAuth2Authorization.Token.CLAIMS_METADATA_NAME] = idToken.claims
                metadata[OAuth2Authorization.Token.INVALIDATED_METADATA_NAME] = false
            }
        }

        val authorization = authorizationBuilder.build()
        authorizationService.save(authorization)

        // 7. 返回认证结果
        return OAuth2AccessTokenAuthenticationToken(
            registeredClient,
            clientPrincipal,
            accessToken,
            refreshToken,
            if (idToken != null) mapOf(OidcParameterNames.ID_TOKEN to idToken) else emptyMap()
        )
    }

    override fun supports(authentication: Class<*>): Boolean {
        return OAuth2PasswordAuthenticationToken::class.java.isAssignableFrom(authentication)
    }

    /** 防爆破计数维度：identifier 恒有；带 IP 时追加 "ip:{ip}" 键。 */
    private fun buildLockKeys(identifier: String, clientIp: String?): List<String> {
        return if (clientIp.isNullOrBlank()) {
            listOf(identifier)
        } else {
            listOf(identifier, "ip:$clientIp")
        }
    }

    private fun recordLoginFailure(lockKeys: List<String>) {
        lockKeys.forEach { key ->
            runCatching { loginAttemptTracker.loginFailed(key) }
                .onFailure { logger.warn("Failed to record login attempt for lock key: {}", it.message) }
        }
    }

    /**
     * 获取已认证的客户端
     */
    private fun getAuthenticatedClientElseThrowInvalidClient(authentication: Authentication): OAuth2ClientAuthenticationToken {
        // 不打印 principal 本体：unauthenticated token 的 toString 可能携带凭据
        logger.debug(
            "getAuthenticatedClientElseThrowInvalidClient: principal class = {}",
            authentication.principal?.javaClass?.name
        )

        // 尝试从 SecurityContextHolder 获取客户端认证
        val clientPrincipalFromContext = SecurityContextHolder.getContext().authentication as? OAuth2ClientAuthenticationToken
        logger.debug(
            "Client principal from SecurityContextHolder: {}, class = {}",
            clientPrincipalFromContext, clientPrincipalFromContext?.javaClass?.name
        )

        var clientPrincipal: OAuth2ClientAuthenticationToken? =
            clientPrincipalFromContext ?: authentication.principal as? OAuth2ClientAuthenticationToken

        // 如果 clientPrincipal 为 null，尝试从请求参数中提取客户端凭据进行认证
        if (clientPrincipal == null) {
            logger.debug("Client principal not found, trying to authenticate from request parameters...")

            // 从 OAuth2PasswordAuthenticationToken 中提取额外参数
            val passwordAuthentication = authentication as? OAuth2PasswordAuthenticationToken
            val additionalParameters = passwordAuthentication?.additionalParameters ?: emptyMap()

            // 提取客户端ID和客户端密钥
            val clientId = additionalParameters["client_id"] as? String
            val clientSecret = additionalParameters["client_secret"] as? String

            if (clientId != null && clientSecret != null) {
                // 查找注册客户端
                val registeredClient = registeredClientRepository.findByClientId(clientId)
                if (registeredClient != null && registeredClient.clientSecret != null) {
                    // 验证客户端密钥：仅 BCrypt（仓储读取时已把 DB 明文重编码为 {bcrypt} 前缀格式）。
                    // 不做任何明文/降级比较——把存储的哈希原文当 secret 提交必须失败。
                    val secretMatch = try {
                        passwordEncoder.matches(clientSecret, registeredClient.clientSecret)
                    } catch (e: Exception) {
                        logger.debug("Client secret encoder validation failed: {}", e.message)
                        false
                    }

                    if (secretMatch) {
                        // 创建客户端认证令牌
                        val authenticatedClient = OAuth2ClientAuthenticationToken(
                            registeredClient,
                            ClientAuthenticationMethod.CLIENT_SECRET_POST,
                            clientSecret
                        )
                        authenticatedClient.isAuthenticated = true
                        clientPrincipal = authenticatedClient
                        logger.debug("Created client principal: {}, authenticated: {}", authenticatedClient.name, authenticatedClient.isAuthenticated)
                    } else {
                        logger.warn("Invalid client secret for client: {}", clientId)
                        throw OAuth2AuthenticationException(OAuth2Error(OAuth2ErrorCodes.INVALID_CLIENT, "Invalid client secret", null))
                    }
                } else {
                    logger.warn("Client not found: {}", clientId)
                    throw OAuth2AuthenticationException(OAuth2Error(OAuth2ErrorCodes.INVALID_CLIENT, "Client not found", null))
                }
            } else {
                logger.warn("Client ID or client secret not found in request parameters")
                throw OAuth2AuthenticationException(OAuth2Error(OAuth2ErrorCodes.INVALID_CLIENT, "Client ID or client secret not found", null))
            }
        }

        val resolvedClientPrincipal = clientPrincipal
            ?: throw OAuth2AuthenticationException(OAuth2Error(OAuth2ErrorCodes.INVALID_CLIENT, "Client principal not found", null))

        logger.debug(
            "getAuthenticatedClientElseThrowInvalidClient: clientPrincipal.isAuthenticated = {}, clientPrincipal.name = {}",
            resolvedClientPrincipal.isAuthenticated, resolvedClientPrincipal.name
        )

        if (!resolvedClientPrincipal.isAuthenticated) {
            logger.error("Client not authenticated: {}", resolvedClientPrincipal.name)
            throw OAuth2AuthenticationException(OAuth2Error(OAuth2ErrorCodes.INVALID_CLIENT, "Client not authenticated", null))
        }

        return resolvedClientPrincipal
    }

    /**
     * 验证并获取授权范围
     */
    private fun validateAndGetAuthorizedScopes(
        requestedScopes: Set<String>?,
        registeredClient: RegisteredClient
    ): Set<String> {
        if (requestedScopes.isNullOrEmpty()) {
            return registeredClient.scopes
        }

        // 验证请求的 scopes 是否都在客户端允许的范围内
        requestedScopes.forEach { scope ->
            if (!registeredClient.scopes.contains(scope)) {
                throw OAuth2AuthenticationException(OAuth2Error(OAuth2ErrorCodes.INVALID_SCOPE))
            }
        }

        return requestedScopes
    }

    /**
     * 创建 Token 上下文
     */
    private fun createTokenContext(
        registeredClient: RegisteredClient,
        clientPrincipal: Authentication,
        principal: Authentication,
        authorizedScopes: Set<String>,
        tokenType: OAuth2TokenType = OAuth2TokenType.ACCESS_TOKEN,
        authorization: OAuth2Authorization? = null
    ): DefaultOAuth2TokenContext {
        val tenantCode = (principal.principal as? UiamUserDetails)?.tenantCode

        val builder = DefaultOAuth2TokenContext.builder()
            .registeredClient(registeredClient)
            .principal(principal)  // 使用原始的 Authentication 对象（包含 CustomUserDetails）
            .authorizationServerContext(AuthorizationServerContextHolder.getContext())
            .authorizedScopes(authorizedScopes)
            .tokenType(tokenType)
            .authorizationGrantType(PASSWORD_GRANT_TYPE)
        // S091×008：携带授权记录骨架（含 RFC 8707 resource 属性）供 customizer 读取
        authorization?.let { builder.authorization(it) }
        return builder
            .authorizationGrant(
                OAuth2PasswordAuthenticationToken(
                    clientPrincipal,
                    principal.name,  // 这里必须是 String
                    "",
                    tenantCode,  // 传递 tenantCode
                    authorizedScopes,
                    if (tenantCode != null) mapOf("tenant_code" to tenantCode) else emptyMap()
                )
            )
            .build()
    }
}
