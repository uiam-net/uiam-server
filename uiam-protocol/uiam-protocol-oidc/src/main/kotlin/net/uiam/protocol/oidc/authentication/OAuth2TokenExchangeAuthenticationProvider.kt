package net.uiam.protocol.oidc.authentication

import org.jooq.DSLContext
import org.slf4j.LoggerFactory
import org.springframework.context.annotation.Lazy
import org.springframework.security.authentication.AuthenticationProvider
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken
import org.springframework.security.core.Authentication
import org.springframework.security.core.GrantedAuthority
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.core.OAuth2AccessToken
import org.springframework.security.oauth2.core.OAuth2AuthenticationException
import org.springframework.security.oauth2.core.OAuth2Error
import org.springframework.security.oauth2.core.OAuth2ErrorCodes
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.jwt.JwtDecoder
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AccessTokenAuthenticationToken
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository
import org.springframework.security.oauth2.server.authorization.context.AuthorizationServerContextHolder
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings
import org.springframework.security.oauth2.server.authorization.token.DefaultOAuth2TokenContext
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenGenerator
import net.uiam.authn.domain.model.AgentBrokerPolicy
import net.uiam.authn.domain.UiamUserDetails
import net.uiam.authn.service.ITokenExchangeService
import net.uiam.core.context.RequestContext
import net.uiam.core.context.runWithoutTenantFilter
import net.uiam.core.service.system.ITenantService
import net.uiam.db.tables.AgentTemplates
import net.uiam.db.tables.AuthnTokenExchangeLogs
import net.uiam.db.tables.IdentityAgentIdentities
import net.uiam.protocol.oidc.config.ResourceIndicators
import java.security.Principal
import java.time.Duration
import java.time.Instant
import java.time.LocalDateTime

/**
 * OAuth2 Token Exchange 授权模式认证提供者 (RFC 8693)
 *
 * 处理 [OAuth2TokenExchangeAuthenticationToken] 的认证逻辑：
 * 1. 验证客户端 + token-exchange grant 授权
 * 2. 解码 subject_token（+ 可选 actor_token）JWT
 * 3. 调用 [ITokenExchangeService.exchangeToken] 完成交换（计算权限交集 / delegation 链）
 * 4. 构造 subject Authentication（principal = [TokenExchangeUserDetails]）
 * 5. 通过 tokenGenerator 生成新的 Access Token JWT
 * 6. 持久化 OAuth2Authorization
 * 7. 写入 authn_token_exchange_logs 审计日志（失败不阻断发 token）
 *
 * 与 password provider 的关键差异：不验证用户名密码；subject 身份来自解码 JWT，
 * 而不是 UserDetailsService。JwtTokenCustomizer 通过 principal.details 读取
 * tenant_id / act / exchange_permissions claim。
 *
 * @author UIAM Team
 */
class OAuth2TokenExchangeAuthenticationProvider(
    @Lazy private val jwtDecoder: JwtDecoder,
    @Lazy private val tokenExchangeService: ITokenExchangeService,
    @Lazy private val authorizationService: OAuth2AuthorizationService,
    @Lazy private val tokenGenerator: OAuth2TokenGenerator<*>,
    @Lazy private val registeredClientRepository: RegisteredClientRepository,
    @Lazy private val dsl: DSLContext,
    @Lazy private val tenantService: ITenantService
) : AuthenticationProvider {

    private val logger = LoggerFactory.getLogger(OAuth2TokenExchangeAuthenticationProvider::class.java)

    override fun authenticate(authentication: Authentication): Authentication {
        val tokenExchangeAuth = authentication as OAuth2TokenExchangeAuthenticationToken
        logger.debug(
            "OAuth2TokenExchangeAuthenticationProvider.authenticate() called, subjectTokenType={}",
            tokenExchangeAuth.subjectTokenType
        )

        // 解析客户端 id（审计日志用，即便认证失败也尽量填充）
        var auditClientId: String? = null
        // 0 = 系统哨兵值（authn_token_exchange_logs.tenant_id 为 BIGINT，与其余表的"系统"语义一致）
        var auditTenantId: Long = 0L
        var auditSubjectJti: String? = null
        var auditSubjectSub: String? = null
        var auditActorSub: String? = null
        var auditExchangedJti: String? = null
        var auditExchangedSub: String? = null

        try {
            // 1. 客户端认证
            val clientPrincipal = SecurityContextHolder.getContext().authentication as? OAuth2ClientAuthenticationToken
                ?: throw OAuth2AuthenticationException(OAuth2Error(OAuth2ErrorCodes.INVALID_CLIENT, "Client not authenticated", null))
            auditClientId = clientPrincipal.name
            logger.debug("clientPrincipal: {}", clientPrincipal.name)

            val registeredClient = registeredClientRepository.findByClientId(clientPrincipal.name)
                ?: throw OAuth2AuthenticationException(OAuth2Error(OAuth2ErrorCodes.INVALID_CLIENT))
            logger.debug("registeredClient found: {}", registeredClient.clientId)

            // 2. 验证客户端是否支持 token-exchange grant type
            if (!registeredClient.authorizationGrantTypes.contains(TOKEN_EXCHANGE_GRANT_TYPE)) {
                throw OAuth2AuthenticationException(OAuth2Error(OAuth2ErrorCodes.UNAUTHORIZED_CLIENT))
            }

            // 3. 设置租户上下文（与 password provider 一致）
            val tenantCode = tokenExchangeAuth.tenantCode
            var resolvedTenantId: Long = 0L
            if (tenantCode != null) {
                try {
                    val tenant = tenantService.getTenantByCode(tenantCode)
                    if (tenant != null) {
                        tenant.internalId?.let {
                            RequestContext.setTenantId(it)
                            resolvedTenantId = it
                            auditTenantId = it
                        }
                        RequestContext.setTenantCode(tenant.code ?: "")
                        logger.info("Tenant context set: id={}, code={}", tenant.internalId, tenant.code)
                    } else {
                        logger.warn("Tenant not found: {}", tenantCode)
                    }
                } catch (e: Exception) {
                    logger.error("Failed to set tenant context", e)
                }
            }

            // 4. 解码 subject_token
            val subjectJwt = decodeJwt(tokenExchangeAuth.subjectToken, "subject_token")
            auditSubjectJti = subjectJwt.claims["jti"]?.toString()
            auditSubjectSub = subjectJwt.subject ?: subjectJwt.claims["user_id"]?.toString()
            val userId = subjectJwt.claims["user_id"]?.toString()
                ?: subjectJwt.claims["membership_id"]?.toString()
                ?: subjectJwt.subject
                ?: throw OAuth2AuthenticationException(
                    OAuth2Error(OAuth2ErrorCodes.INVALID_GRANT, "subject_token missing user identity claim", null)
                )
            val subjectTenantId = subjectJwt.claims["tenant_id"]?.toString()
            if (subjectTenantId != null) {
                subjectTenantId.toLongOrNull()?.let {
                    resolvedTenantId = it
                    auditTenantId = it
                }
            }
            logger.debug("subject decoded: userId={}, tenantId={}", userId, subjectTenantId)

            // 5. 解码 actor_token（可选）
            var actorClientId: String? = null
            var actorJwt: Jwt? = null
            if (!tokenExchangeAuth.actorToken.isNullOrEmpty()) {
                actorJwt = decodeJwt(tokenExchangeAuth.actorToken, "actor_token")
                auditActorSub = actorJwt.subject ?: actorJwt.claims["client_id"]?.toString()
                actorClientId = actorJwt.claims["client_id"]?.toString() ?: actorJwt.subject
                logger.debug("actor decoded: clientId={}", actorClientId)
            }

            // 6. Batch 2A：若请求指定了 target_agent_uuid，先验证受信任 Broker 策略与托管归属
            val appId = registeredClient.clientSettings.getSetting<Number>("uiam.application_id")?.toLong()
            val targetAgentUuid = tokenExchangeAuth.targetAgentUuid?.trim()?.takeIf { it.isNotEmpty() }
            val isAutonomousAgentSubject = subjectJwt.claims["user_id"] == null &&
                subjectJwt.claims["principal_type"]?.toString() in setOf("agent", "machine", "client")

            val brokerHostedGov: AgentDelegationGovernance? = if (targetAgentUuid != null) {
                val brokerPolicy = registeredClient.clientSettings
                    .getSetting<AgentBrokerPolicy>(AgentBrokerPolicy.CLIENT_SETTING_KEY)
                if (brokerPolicy == null || !brokerPolicy.enabled) {
                    throw OAuth2AuthenticationException(
                        OAuth2Error(
                            OAuth2ErrorCodes.UNAUTHORIZED_CLIENT,
                            "Client ${registeredClient.clientId} is not authorized as an Agent Broker",
                            null
                        )
                    )
                }
                if (!brokerPolicy.isAudienceAllowed(tokenExchangeAuth.audience)) {
                    throw OAuth2AuthenticationException(
                        OAuth2Error(
                            OAuth2ErrorCodes.INVALID_REQUEST,
                            "Requested audience is not allowed by agent_broker_policy",
                            null
                        )
                    )
                }
                if (isAutonomousAgentSubject && !brokerPolicy.allowAutonomousIssuance) {
                    throw OAuth2AuthenticationException(
                        OAuth2Error(
                            OAuth2ErrorCodes.UNAUTHORIZED_CLIENT,
                            "Broker client is not allowed to issue autonomous agent tokens",
                            null
                        )
                    )
                }
                if (!isAutonomousAgentSubject && !brokerPolicy.allowDelegationOnBehalfOf) {
                    throw OAuth2AuthenticationException(
                        OAuth2Error(
                            OAuth2ErrorCodes.UNAUTHORIZED_CLIENT,
                            "Broker client is not allowed to issue delegated tokens on behalf of users",
                            null
                        )
                    )
                }
                val brokerAppId = appId ?: throw OAuth2AuthenticationException(
                    OAuth2Error(OAuth2ErrorCodes.INVALID_CLIENT, "Broker application_id missing", null)
                )
                queryBrokerHostedAgentGovernance(targetAgentUuid, brokerAppId, resolvedTenantId)
                    ?: throw OAuth2AuthenticationException(
                        OAuth2Error(
                            OAuth2ErrorCodes.INVALID_GRANT,
                            "Hosted agent not found or not owned by broker: $targetAgentUuid",
                            null
                        )
                    )
            } else {
                null
            }

            // 7. 调用 Token Exchange 服务
            val requestedScope = tokenExchangeAuth.scopes?.joinToString(" ")
            val resp = tokenExchangeService.exchangeToken(
                subjectJwt,
                actorJwt,
                registeredClient.clientId,
                tokenExchangeAuth.requestedTokenType,
                requestedScope,
                resolvedTenantId,
                targetAgentUuid
            )

            // 8. 校验交换结果
            // 注：accessToken 由本 provider 在第 10 步生成，服务返回的占位空串不作为失败依据
            //（GW-0 实测：原 `resp.accessToken.isEmpty()` 条件使所有 exchange 请求必然 invalid_grant）
            if (resp.exchangeType == null) {
                throw OAuth2AuthenticationException(
                    OAuth2Error(OAuth2ErrorCodes.INVALID_GRANT, "Token exchange rejected by service", null)
                )
            }

            // 查询调用方是否为已登记 Agent（独立型按 appId 查，托管型取 brokerHostedGov；ADR-2 禁用无痕 Impersonation）
            val agentGov = brokerHostedGov ?: appId?.let { queryAgentDelegationGovernance(it) }
            val effectiveExchangeType = if (agentGov != null) "delegation" else resp.exchangeType
            // delegation 模式下使用服务返回的 actor client_id（Agent 未传 actor_token 时回落自身 clientId）
            val effectiveActorClientId = resp.actorClientId
                ?: actorClientId
                ?: if (agentGov != null) registeredClient.clientId else null

            // 9. 构造 subject Authentication
            val userDetails = TokenExchangeUserDetails(
                userId = userId,
                tenantId = subjectTenantId,
                tenantCode = tenantCode ?: "",
                spaceId = null
            )
            val subjectAuth = UsernamePasswordAuthenticationToken(
                userDetails,
                null, // credentials
                userDetails.authorities
            )

            val detailsMap = mutableMapOf<String, Any>(
                "tenant_id" to (subjectTenantId ?: resolvedTenantId.toString()),
                "exchange_permissions" to resp.permissions.joinToString(","),
                "exchange_type" to (effectiveExchangeType ?: "")
            )
            // Batch 2A：透传上游外部调用方归因（如 Codex / 业务应用的 azp 与 client_trust_level）
            val upstreamCallerClientId = subjectJwt.claims["caller_client_id"]?.toString()?.takeIf { it.isNotBlank() }
                ?: subjectJwt.claims["azp"]?.toString()?.takeIf { it.isNotBlank() }
                ?: subjectJwt.claims["client_id"]?.toString()?.takeIf { it.isNotBlank() }
            if (upstreamCallerClientId != null && upstreamCallerClientId != registeredClient.clientId) {
                detailsMap["caller_client_id"] = upstreamCallerClientId
            }
            subjectJwt.claims["client_trust_level"]?.toString()?.takeIf { it.isNotBlank() }?.let {
                detailsMap["client_trust_level"] = it
            }
            if (isAutonomousAgentSubject) {
                detailsMap["subject_is_agent"] = "true"
                subjectJwt.claims["agent_id"]?.toString()?.takeIf { it.isNotBlank() }?.let {
                    detailsMap["subject_agent_id"] = it
                }
            }
            // P5: RFC 8693 audience 参数接通（converter 已解析，此前未消费）
            tokenExchangeAuth.audience
                ?.filter { it.isNotBlank() }
                ?.takeIf { it.isNotEmpty() }
                ?.let { aud -> detailsMap["audience"] = aud.toList() }
            // RFC 8707 resource indicators（UTIS 验收 follow-up A）：token-exchange 无 authorize
            // 存档授权记录，customizer 的 fromAuthorization 拿不到 resource；在此解析规范化后塞
            // details，JwtTokenCustomizer 兜底消费并经 ProtectedResourceRegistry 治理写入 aud。
            val requestedResources = resolveRequestedResourceIndicators(tokenExchangeAuth.resources)
            if (requestedResources.isNotEmpty()) {
                detailsMap["resource_indicators"] = requestedResources
            }
            if (effectiveExchangeType == "delegation" && effectiveActorClientId != null) {
                // P5 + 2A + P1-A：若发起方是已登记 Agent（或 Broker 托管 Agent），强制执行 lifecycle_status / AIC /
                // allow_delegation / 实例级 max_delegation_depth；普通 M2M 应用保持默认 3 跳。
                assertAgentDelegationAllowed(agentGov, subjectJwt.claims["act"], effectiveActorClientId)
                // RFC 8693 act claim（P3 多跳嵌套 + P1-A Agent 双轨标识 + Batch 2A Broker hosted_by）
                val newAct = mutableMapOf<String, Any>(
                    "sub" to effectiveActorClientId,
                    "client_id" to effectiveActorClientId
                )
                if (brokerHostedGov != null) {
                    newAct["hosted_by"] = registeredClient.clientId
                    detailsMap["hosted_by"] = registeredClient.clientId
                }
                if (upstreamCallerClientId != null && upstreamCallerClientId != registeredClient.clientId) {
                    newAct["caller_client_id"] = upstreamCallerClientId
                }
                if (agentGov != null) {
                    agentGov.agentUuid?.let {
                        newAct["agent_id"] = it
                        detailsMap["agent_id"] = it
                    }
                    agentGov.aic?.takeIf { it.isNotBlank() }?.let {
                        newAct["aic"] = it
                        detailsMap["aic"] = it
                    }
                    agentGov.autonomyLevel?.takeIf { it.isNotBlank() }?.let {
                        newAct["autonomy_level"] = it
                        detailsMap["autonomy_level"] = it
                    }
                    detailsMap["delegation_mode"] = if (isAutonomousAgentSubject) "autonomous_delegated" else "delegated"
                    if (isAutonomousAgentSubject) {
                        subjectJwt.claims["agent_id"]?.toString()?.takeIf { it.isNotBlank() }?.let {
                            newAct["subject_agent_id"] = it
                        }
                    }
                    if (agentGov.spaceId != null && agentGov.spaceId > 0L) {
                        detailsMap["agent_space_id"] = agentGov.spaceId.toString()
                    }
                }
                val existingAct = subjectJwt.claims["act"]
                if (existingAct != null) {
                    newAct["act"] = existingAct
                }
                detailsMap["act"] = newAct
            }

            // B9：受信任客户端的扩展 claim 与 TTL 策略（未配置策略的客户端携带扩展参数会被忽略）
            val policyClient = applyClaimPolicy(
                registeredClient = registeredClient,
                requestedExtraClaims = tokenExchangeAuth.requestedExtraClaims,
                detailsMap = detailsMap
            )
            // P1-A：委托令牌 TTL 单调递减（min(client/policy TTL, template/override TTL, subject_token 剩余 TTL)）；
            // 若 B9 受信任客户端策略对特定外锚定主体（如 chat-session 24h）显式配置了 ttl_overrides_seconds，
            // 则保留策略覆盖 TTL，不再被 M2M subject_token 的 900s 剩余有效期二次截断。
            val effectiveRegisteredClient = applyMonotonicTtlCap(
                registeredClient = policyClient,
                agentGov = agentGov,
                subjectExpiresAt = subjectJwt.expiresAt,
                honorExplicitPolicyTtl = detailsMap[B9_TTL_OVERRIDE_APPLIED_KEY] == true
            )

            // 人类委托交换透传 membership_uuid（外锚定执行令牌不透传人类 membership_uuid）
            if (!detailsMap.containsKey("override_principal_type")) {
                val subjectMembershipUuid = subjectJwt.claims["membership_uuid"]?.toString()?.takeIf { it.isNotBlank() }
                if (subjectMembershipUuid != null) {
                    detailsMap["membership_uuid"] = subjectMembershipUuid
                }
            }

            subjectAuth.details = detailsMap

            // 9. 计算授权 scope
            val authorizedScopes = validateAndGetAuthorizedScopes(
                resp.scope.split(" ").filter { it.isNotBlank() }.toSet().ifEmpty { tokenExchangeAuth.scopes },
                effectiveRegisteredClient
            )

            // 10. 生成 Access Token
            val tokenContext = createTokenContext(
                effectiveRegisteredClient,
                clientPrincipal,
                subjectAuth,
                authorizedScopes
            )

            val generatedAccessToken = tokenGenerator.generate(tokenContext)
                ?: throw OAuth2AuthenticationException(
                    OAuth2Error(OAuth2ErrorCodes.SERVER_ERROR, "Failed to generate access token", null)
                )

            val accessToken = OAuth2AccessToken(
                OAuth2AccessToken.TokenType.BEARER,
                (generatedAccessToken as Jwt).tokenValue,
                generatedAccessToken.issuedAt,
                generatedAccessToken.expiresAt,
                authorizedScopes
            )

            auditExchangedJti = generatedAccessToken.claims["jti"]?.toString()
            auditExchangedSub = generatedAccessToken.claims["sub"]?.toString()

            // 11. 持久化 OAuth2Authorization
            val authorization = OAuth2Authorization.withRegisteredClient(registeredClient)
                .principalName(userId)
                .authorizationGrantType(TOKEN_EXCHANGE_GRANT_TYPE)
                .authorizedScopes(authorizedScopes)
                .attribute(Principal::class.java.name, subjectAuth)
                .token(accessToken) { metadata ->
                    metadata[OAuth2Authorization.Token.CLAIMS_METADATA_NAME] = generatedAccessToken.claims
                    metadata[OAuth2Authorization.Token.INVALIDATED_METADATA_NAME] = false
                }
                .build()
            authorizationService.save(authorization)

            // 12. 审计日志（成功）—— 失败不阻断 token 返回
            writeAuditLog(
                clientId = auditClientId,
                tenantId = auditTenantId,
                status = "success",
                originalTokenId = auditSubjectJti,
                originalSubject = auditSubjectSub,
                originalActor = auditActorSub,
                exchangedTokenId = auditExchangedJti,
                exchangedSubject = auditExchangedSub,
                exchangedActor = effectiveActorClientId,
                requestedTokenType = tokenExchangeAuth.requestedTokenType,
                requestedScope = requestedScope,
                grantedScope = resp.scope,
                exchangeType = resp.exchangeType,
                errorCode = null,
                errorDescription = null
            )

            // 13. 返回
            return OAuth2AccessTokenAuthenticationToken(
                registeredClient,
                clientPrincipal,
                accessToken,
                null, // refresh token —— token-exchange 默认不发 refresh
                emptyMap()
            )
        } catch (ex: OAuth2AuthenticationException) {
            // 失败审计
            try {
                writeAuditLog(
                    clientId = auditClientId ?: "unknown",
                    tenantId = auditTenantId,
                    status = "failed",
                    originalTokenId = auditSubjectJti,
                    originalSubject = auditSubjectSub,
                    originalActor = auditActorSub,
                    exchangedTokenId = null,
                    exchangedSubject = null,
                    exchangedActor = null,
                    requestedTokenType = tokenExchangeAuth.requestedTokenType,
                    requestedScope = tokenExchangeAuth.scopes?.joinToString(" "),
                    grantedScope = null,
                    exchangeType = null,
                    errorCode = ex.error.errorCode,
                    errorDescription = ex.error.description
                )
            } catch (auditEx: Exception) {
                logger.warn("Failed to write token-exchange audit log (failed path)", auditEx)
            }
            throw ex
        } catch (ex: Exception) {
            try {
                writeAuditLog(
                    clientId = auditClientId ?: "unknown",
                    tenantId = auditTenantId,
                    status = "failed",
                    originalTokenId = auditSubjectJti,
                    originalSubject = auditSubjectSub,
                    originalActor = auditActorSub,
                    exchangedTokenId = null,
                    exchangedSubject = null,
                    exchangedActor = null,
                    requestedTokenType = tokenExchangeAuth.requestedTokenType,
                    requestedScope = tokenExchangeAuth.scopes?.joinToString(" "),
                    grantedScope = null,
                    exchangeType = null,
                    errorCode = OAuth2ErrorCodes.INVALID_GRANT,
                    errorDescription = ex.message
                )
            } catch (auditEx: Exception) {
                logger.warn("Failed to write token-exchange audit log (failed path)", auditEx)
            }
            throw OAuth2AuthenticationException(
                OAuth2Error(OAuth2ErrorCodes.INVALID_GRANT, ex.message, null),
                ex
            )
        }
    }

    override fun supports(authentication: Class<*>): Boolean {
        return OAuth2TokenExchangeAuthenticationToken::class.java.isAssignableFrom(authentication)
    }

    /** 按 application_id 跨租户单行查询独立型 Agent 委托治理字段（普通 M2M 无登记行返回 null）。 */
    private fun queryAgentDelegationGovernance(applicationId: Long): AgentDelegationGovernance? {
        return runCatching {
            runWithoutTenantFilter {
                val t = IdentityAgentIdentities.IDENTITY_AGENT_IDENTITIES
                val tpl = AgentTemplates.AGENT_TEMPLATES
                val row = dsl.select(
                    t.UUID,
                    t.LIFECYCLE_STATUS,
                    t.AIC,
                    t.AIC_STATUS,
                    t.ALLOW_DELEGATION,
                    t.MAX_DELEGATION_DEPTH,
                    t.SPACE_ID,
                    t.AUTONOMY_LEVEL,
                    t.MAX_TOKEN_TTL_OVERRIDE,
                    tpl.MAX_TOKEN_TTL_SECONDS
                )
                    .from(t)
                    .leftJoin(tpl).on(t.TEMPLATE_ID.eq(tpl.ID))
                    .where(t.APPLICATION_ID.eq(applicationId))
                    .and(t.DELETED_AT.isNull)
                    .limit(1)
                    .fetchOne() ?: return@runWithoutTenantFilter null
                val effectiveTtl = listOfNotNull(
                    row[tpl.MAX_TOKEN_TTL_SECONDS],
                    row[t.MAX_TOKEN_TTL_OVERRIDE]
                ).filter { it > 0 }.minOrNull()
                AgentDelegationGovernance(
                    lifecycleStatus = row[t.LIFECYCLE_STATUS],
                    aic = row[t.AIC],
                    aicStatus = row[t.AIC_STATUS],
                    allowDelegation = (row[t.ALLOW_DELEGATION]?.toInt() ?: 0) != 0,
                    maxDelegationDepth = row[t.MAX_DELEGATION_DEPTH]?.toInt(),
                    agentUuid = row[t.UUID],
                    spaceId = row[t.SPACE_ID],
                    autonomyLevel = row[t.AUTONOMY_LEVEL],
                    effectiveMaxTokenTtlSeconds = effectiveTtl
                )
            }
        }.getOrNull()
    }

    /**
     * Batch 2A：按 target_agent_uuid + broker_application_id + tenant_id 查询托管型数字员工治理快照。
     * 强校验 hosting_mode=PLATFORM_HOSTED 与 broker 归属及租户隔离，越权/不存在一律返回 null（由调用方 fail-closed 拒）。
     */
    internal fun queryBrokerHostedAgentGovernance(
        targetAgentUuid: String,
        brokerApplicationId: Long,
        tenantId: Long
    ): AgentDelegationGovernance? {
        return runCatching {
            runWithoutTenantFilter {
                val t = IdentityAgentIdentities.IDENTITY_AGENT_IDENTITIES
                val tpl = AgentTemplates.AGENT_TEMPLATES
                var cond = t.UUID.eq(targetAgentUuid)
                    .and(t.HOSTING_MODE.eq("PLATFORM_HOSTED"))
                    .and(t.BROKER_APPLICATION_ID.eq(brokerApplicationId))
                    .and(t.DELETED_AT.isNull)
                if (tenantId > 0L) {
                    cond = cond.and(t.TENANT_ID.eq(tenantId))
                }
                val row = dsl.select(
                    t.UUID,
                    t.LIFECYCLE_STATUS,
                    t.AIC,
                    t.AIC_STATUS,
                    t.ALLOW_DELEGATION,
                    t.MAX_DELEGATION_DEPTH,
                    t.SPACE_ID,
                    t.AUTONOMY_LEVEL,
                    t.MAX_TOKEN_TTL_OVERRIDE,
                    tpl.MAX_TOKEN_TTL_SECONDS
                )
                    .from(t)
                    .leftJoin(tpl).on(t.TEMPLATE_ID.eq(tpl.ID))
                    .where(cond)
                    .limit(1)
                    .fetchOne() ?: return@runWithoutTenantFilter null
                val effectiveTtl = listOfNotNull(
                    row[tpl.MAX_TOKEN_TTL_SECONDS],
                    row[t.MAX_TOKEN_TTL_OVERRIDE]
                ).filter { it > 0 }.minOrNull()
                AgentDelegationGovernance(
                    lifecycleStatus = row[t.LIFECYCLE_STATUS],
                    aic = row[t.AIC],
                    aicStatus = row[t.AIC_STATUS],
                    allowDelegation = (row[t.ALLOW_DELEGATION]?.toInt() ?: 0) != 0,
                    maxDelegationDepth = row[t.MAX_DELEGATION_DEPTH]?.toInt(),
                    agentUuid = row[t.UUID],
                    spaceId = row[t.SPACE_ID],
                    autonomyLevel = row[t.AUTONOMY_LEVEL],
                    effectiveMaxTokenTtlSeconds = effectiveTtl
                )
            }
        }.getOrNull()
    }

    /**
     * 解码 JWT，抛出 INVALID_GRANT on failure。
     */
    private fun decodeJwt(token: String, label: String): Jwt {
        return try {
            jwtDecoder.decode(token)
        } catch (e: Exception) {
            logger.warn("Failed to decode {} JWT: {}", label, e.message)
            throw OAuth2AuthenticationException(
                OAuth2Error(OAuth2ErrorCodes.INVALID_GRANT, "Invalid $label token: ${e.message}", null),
                e
            )
        }
    }

    /**
     * 验证并获取授权 scope（与 password provider 行为一致：请求为空则用客户端默认）。
     */
    private fun validateAndGetAuthorizedScopes(
        requestedScopes: Set<String>?,
        registeredClient: RegisteredClient
    ): Set<String> {
        if (requestedScopes.isNullOrEmpty()) {
            return registeredClient.scopes
        }
        requestedScopes.forEach { scope ->
            if (!registeredClient.scopes.contains(scope)) {
                throw OAuth2AuthenticationException(OAuth2Error(OAuth2ErrorCodes.INVALID_SCOPE))
            }
        }
        return requestedScopes
    }

    /**
     * 创建 Token 上下文（与 password provider 同构，grant type 替换为 TOKEN_EXCHANGE）。
     */
    private fun createTokenContext(
        registeredClient: RegisteredClient,
        clientPrincipal: Authentication,
        principal: Authentication,
        authorizedScopes: Set<String>,
        tokenType: OAuth2TokenType = OAuth2TokenType.ACCESS_TOKEN
    ): DefaultOAuth2TokenContext {
        val tenantCode = (principal.principal as? UiamUserDetails)?.tenantCode

        return DefaultOAuth2TokenContext.builder()
            .registeredClient(registeredClient)
            .principal(principal)
            .authorizationServerContext(AuthorizationServerContextHolder.getContext())
            .authorizedScopes(authorizedScopes)
            .tokenType(tokenType)
            .authorizationGrantType(TOKEN_EXCHANGE_GRANT_TYPE)
            .authorizationGrant(
                OAuth2TokenExchangeAuthenticationToken(
                    clientPrincipal,
                    "", // subjectToken 占位：token 已生成，此处只为满足 builder
                    OAuth2TokenExchangeAuthenticationToken.SUBJECT_TOKEN_TYPE_ACCESS_TOKEN,
                    null,
                    null,
                    null,
                    null,
                    authorizedScopes,
                    tenantCode,
                    if (tenantCode != null) mapOf("tenant_code" to tenantCode) else emptyMap()
                )
            )
            .build()
    }

    /**
     * 写入 authn_token_exchange_logs 审计日志。失败仅打 warn，不抛异常。
     *
     * 必填非空列：ID (BIGINT)、TENANT_ID (BIGINT)、CLIENT_ID、STATUS、CREATED_AT。
     */
    private fun writeAuditLog(
        clientId: String,
        tenantId: Long,
        status: String,
        originalTokenId: String?,
        originalSubject: String?,
        originalActor: String?,
        exchangedTokenId: String?,
        exchangedSubject: String?,
        exchangedActor: String?,
        requestedTokenType: String?,
        requestedScope: String?,
        grantedScope: String?,
        exchangeType: String?,
        errorCode: String?,
        errorDescription: String?
    ) {
        try {
            val t = AuthnTokenExchangeLogs.AUTHN_TOKEN_EXCHANGE_LOGS
            dsl.insertInto(t)
                .set(t.ID, generateId())
                .set(t.TENANT_ID, tenantId)
                .set(t.CLIENT_ID, clientId)
                .set(t.STATUS, status)
                .set(t.CREATED_AT, LocalDateTime.now())
                .set(t.ORIGINAL_TOKEN_ID, originalTokenId)
                .set(t.ORIGINAL_SUBJECT, originalSubject)
                .set(t.ORIGINAL_ACTOR, originalActor)
                .set(t.EXCHANGED_TOKEN_ID, exchangedTokenId)
                .set(t.EXCHANGED_SUBJECT, exchangedSubject)
                .set(t.EXCHANGED_ACTOR, exchangedActor)
                .set(t.REQUESTED_TOKEN_TYPE, requestedTokenType)
                .set(t.REQUESTED_SCOPE, requestedScope)
                .set(t.GRANTED_SCOPE, grantedScope)
                .set(t.EXCHANGE_TYPE, exchangeType)
                .set(t.ERROR_CODE, errorCode)
                .set(t.ERROR_DESCRIPTION, errorDescription)
                .execute()
        } catch (e: Exception) {
            logger.warn("Failed to write token-exchange audit log: {}", e.message, e)
        }
    }

    /**
     * 简单 ID 生成（基于 currentTimeMillis + 随机扰动）。
     *
     * 生产级 ID 理论上应由 Snowflake 生成器负责；审计日志对 ID 唯一性的要求
     * 远低于业务表，用时间戳 + 随机后缀已足够，且不引入新依赖。
     */
    private fun generateId(): Long {
        val base = System.currentTimeMillis()
        val rand = (kotlin.random.Random.nextInt(0, 1000)).toLong()
        return base * 1000L + rand
    }

    /**
     * 最小化的 [UiamUserDetails] 实现，用于 token-exchange 的 subject Authentication。
     *
     * `CustomUserDetails` 位于 authn-biz（本模块不可见），所以这里内联一个匿名实现。
     * JwtTokenCustomizer 通过 `actualPrincipal is UiamUserDetails` 路径读取
     * userId，其余 UserDetails 方法返回安全默认值。
     */
    private class TokenExchangeUserDetails(
        override val userId: String,
        override val tenantId: String?,
        override val tenantCode: String,
        override val spaceId: String?
    ) : UiamUserDetails {

        private val authorities: Collection<GrantedAuthority> = emptyList()

        override fun getUsername(): String = userId

        override fun getPassword(): String? = null

        override fun getAuthorities(): Collection<GrantedAuthority> = authorities

        override fun isAccountNonExpired(): Boolean = true

        override fun isAccountNonLocked(): Boolean = true

        override fun isCredentialsNonExpired(): Boolean = true

        override fun isEnabled(): Boolean = true
    }

    /** 2A + P1-A：Agent 委托治理快照（供 [assertAgentDelegationAllowed] 纯函数判定）。 */
    internal data class AgentDelegationGovernance(
        val lifecycleStatus: String?,
        val aic: String?,
        val aicStatus: String?,
        val allowDelegation: Boolean,
        val maxDelegationDepth: Int?,
        val agentUuid: String? = null,
        val spaceId: Long? = null,
        val autonomyLevel: String? = null,
        val effectiveMaxTokenTtlSeconds: Int? = null
    )

    companion object {
        @JvmStatic
        private val TOKEN_EXCHANGE_GRANT_TYPE: AuthorizationGrantType =
            OAuth2TokenExchangeAuthenticationToken.TOKEN_EXCHANGE_GRANT_TYPE

        /** 委托链最大深度（spec §7 #3，默认 3 跳；模板/实例级可配在 2A 接入）。 */
        const val MAX_ACT_CHAIN_DEPTH = 3

        /**
         * RFC 8707 resource indicators 规范化（纯函数，供 provider 与单测共用）：
         * [ResourceIndicators.parse] 做小写 host、默认端口剥离、去重保序，非法值丢弃；
         * 缺失/全非法 → 空表。
         */
        @JvmStatic
        internal fun resolveRequestedResourceIndicators(resources: Set<String>?): List<String> {
            val trimmed = resources?.map { it.trim() }?.filter { it.isNotBlank() }?.takeIf { it.isNotEmpty() }
                ?: return emptyList()
            return ResourceIndicators.parse(trimmed)
        }

        /** 内部标记：B9 策略显式命中 ttl_overrides_seconds（不写入 JWT，仅告知单调 TTL 截断逻辑）。 */
        internal const val B9_TTL_OVERRIDE_APPLIED_KEY = "b9_ttl_override_applied"

        /**
         * 2A Agent 委托治理校验（纯函数，供 provider 与单测共用）：
         * - `governance == null`（普通 M2M 应用）→ 仅校验默认 [MAX_ACT_CHAIN_DEPTH] 与防环；
         * - 已登记 Agent → 校验 `lifecycle_status == ACTIVE`、AIC 合法性、`allow_delegation == true`、
         *   实例级 `max_delegation_depth`（封顶于 [MAX_ACT_CHAIN_DEPTH]）及防环。
         */
        @JvmStatic
        internal fun assertAgentDelegationAllowed(
            governance: AgentDelegationGovernance?,
            existingAct: Any?,
            actorClientId: String
        ) {
            if (governance == null) {
                assertChainExtendable(existingAct, actorClientId, MAX_ACT_CHAIN_DEPTH)
                return
            }
            val lifecycle = governance.lifecycleStatus?.takeIf { it.isNotBlank() } ?: "ACTIVE"
            if (lifecycle != "ACTIVE") {
                throw OAuth2AuthenticationException(
                    OAuth2Error(
                        OAuth2ErrorCodes.INVALID_GRANT,
                        "Agent lifecycle status ($lifecycle) does not permit delegation",
                        null
                    )
                )
            }
            val hasAic = !governance.aic.isNullOrBlank()
            val aicBlocked = if (hasAic) {
                governance.aicStatus != "REGISTERED"
            } else {
                governance.aicStatus != null &&
                    governance.aicStatus != "REGISTERED" &&
                    governance.aicStatus != "PENDING"
            }
            if (aicBlocked) {
                throw OAuth2AuthenticationException(
                    OAuth2Error(
                        OAuth2ErrorCodes.INVALID_GRANT,
                        "Agent AIC status (${governance.aicStatus}) does not permit delegation",
                        null
                    )
                )
            }
            if (!governance.allowDelegation) {
                throw OAuth2AuthenticationException(
                    OAuth2Error(
                        OAuth2ErrorCodes.INVALID_GRANT,
                        "Agent is not allowed to perform token exchange delegation",
                        null
                    )
                )
            }
            val effectiveMaxDepth = (governance.maxDelegationDepth ?: MAX_ACT_CHAIN_DEPTH)
                .coerceIn(1, MAX_ACT_CHAIN_DEPTH)
            assertChainExtendable(existingAct, actorClientId, effectiveMaxDepth)
        }

        /** 计算 act 链深度：顶层为 1，每层嵌套 +1；非 Map（含 null）为 0。 */
        @JvmStatic
        internal fun actChainDepth(act: Any?): Int {
            if (act !is Map<*, *>) return 0
            val nested = act["act"] ?: return 1
            return 1 + actChainDepth(nested)
        }

        /** 收集链上全部 sub 值（环检测用）。 */
        @JvmStatic
        internal fun actChainSubjects(act: Any?): Set<String> {
            if (act !is Map<*, *>) return emptySet()
            val subs = mutableSetOf<String>()
            act["sub"]?.toString()?.let { subs.add(it) }
            subs.addAll(actChainSubjects(act["act"]))
            return subs
        }

        /**
         * B9 受信任客户端扩展策略裁决（纯函数，便于直接单测）。
         *
         * 1. 未配置策略或未请求 `principal_type` → 原样返回，不写任何扩展 claim；
         * 2. 请求了 `principal_type` 但不在白名单 → fail-closed 抛 INVALID_REQUEST；
         * 3. 命中白名单 → 写 `override_principal_type` + `external_execution=true`，按策略白名单
         *    收口 `tenant_id`（需 `allowExternalTenantId`）及其他允许的扩展 claim；
         * 4. 若该 `principal_type` 配置了 TTL 覆盖（如 `chat-session` 86400s），克隆
         *    [RegisteredClient] 仅对本次签发生效。
         */
        @JvmStatic
        internal fun applyClaimPolicy(
            registeredClient: RegisteredClient,
            requestedExtraClaims: Map<String, String>,
            detailsMap: MutableMap<String, Any>
        ): RegisteredClient {
            val policy = registeredClient.clientSettings
                .getSetting<TokenExchangeClaimPolicy>(TokenExchangeClaimPolicy.CLIENT_SETTING_KEY)
                ?: return registeredClient
            if (!policy.isEnabled()) return registeredClient

            val requestedPrincipalType = requestedExtraClaims["principal_type"] ?: return registeredClient
            if (requestedPrincipalType !in policy.allowedPrincipalTypes) {
                throw OAuth2AuthenticationException(
                    OAuth2Error(
                        OAuth2ErrorCodes.INVALID_REQUEST,
                        "principal_type '$requestedPrincipalType' is not allowed for client ${registeredClient.clientId}",
                        null
                    )
                )
            }

            detailsMap["override_principal_type"] = requestedPrincipalType
            detailsMap[TokenExchangeClaimPolicy.EXTERNAL_EXECUTION_CLAIM] = true

            val extraClaims = mutableMapOf<String, String>()
            for ((key, value) in requestedExtraClaims) {
                if (key == "principal_type") continue
                if (key == "tenant_id") {
                    if (policy.isExtraClaimAllowed("tenant_id")) {
                        detailsMap["external_tenant_id"] = value
                    }
                } else if (policy.isExtraClaimAllowed(key)) {
                    extraClaims[key] = value
                }
            }
            if (extraClaims.isNotEmpty()) {
                detailsMap["extra_claims"] = extraClaims
            }

            val ttlOverride = policy.resolveTtlOverrideSeconds(requestedPrincipalType) ?: return registeredClient
            detailsMap[B9_TTL_OVERRIDE_APPLIED_KEY] = true
            val updatedTokenSettings = TokenSettings.withSettings(registeredClient.tokenSettings.settings)
                .accessTokenTimeToLive(Duration.ofSeconds(ttlOverride))
                .build()
            return RegisteredClient.from(registeredClient)
                .tokenSettings(updatedTokenSettings)
                .build()
        }

        /**
         * P1-A 委托令牌 TTL 单调递减：
         * `capped = min(client_default_ttl, template_or_override_ttl, subject_token_remaining_ttl)`。
         * 当 [honorExplicitPolicyTtl] 为 true（B9 策略显式指定了外锚定主体的覆盖 TTL，如 chat-session 24h）时，
         * 跳过 `subject_token_remaining_ttl` 截断，避免被 M2M 900s 源票砍断。
         */
        @JvmStatic
        internal fun applyMonotonicTtlCap(
            registeredClient: RegisteredClient,
            agentGov: AgentDelegationGovernance?,
            subjectExpiresAt: Instant?,
            now: Instant = Instant.now(),
            honorExplicitPolicyTtl: Boolean = false
        ): RegisteredClient {
            val clientTtl = registeredClient.tokenSettings.accessTokenTimeToLive.seconds
            val templateTtl = agentGov?.effectiveMaxTokenTtlSeconds?.takeIf { it > 0 }?.toLong()
            val subjectRemaining = if (honorExplicitPolicyTtl) {
                null
            } else {
                subjectExpiresAt?.let {
                    Duration.between(now, it).seconds.coerceAtLeast(1L)
                }
            }
            val cappedSeconds = listOfNotNull(clientTtl, templateTtl, subjectRemaining)
                .filter { it > 0L }
                .minOrNull() ?: return registeredClient
            if (cappedSeconds >= clientTtl) return registeredClient
            val updatedTokenSettings = TokenSettings.withSettings(registeredClient.tokenSettings.settings)
                .accessTokenTimeToLive(Duration.ofSeconds(cappedSeconds))
                .build()
            return RegisteredClient.from(registeredClient)
                .tokenSettings(updatedTokenSettings)
                .build()
        }

        /**
         * 校验「在 existing 链上再延长一跳 actorClientId」是否合法：
         * 深度不超上限，且 actor 不在链上（防环）。
         */
        @JvmStatic
        internal fun assertChainExtendable(
            existingAct: Any?,
            actorClientId: String,
            maxDepth: Int = MAX_ACT_CHAIN_DEPTH
        ) {
            if (actChainDepth(existingAct) + 1 > maxDepth) {
                throw OAuth2AuthenticationException(
                    OAuth2Error(
                        OAuth2ErrorCodes.INVALID_GRANT,
                        "Delegation chain depth exceeds $maxDepth",
                        null
                    )
                )
            }
            if (actorClientId in actChainSubjects(existingAct)) {
                throw OAuth2AuthenticationException(
                    OAuth2Error(
                        OAuth2ErrorCodes.INVALID_GRANT,
                        "Delegation chain cycle detected for actor $actorClientId",
                        null
                    )
                )
            }
        }
    }
}
