package net.uiam.protocol.oidc.config

import org.jooq.DSLContext
import org.slf4j.LoggerFactory
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer
import net.uiam.authn.domain.UiamUserDetails
import net.uiam.core.context.RequestContext
import net.uiam.core.context.runWithoutTenantFilter
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.db.tables.AgentTemplates
import net.uiam.db.tables.IdentityAgentIdentities
import net.uiam.db.tables.IdentityMemberships
import net.uiam.protocol.oidc.context.OAuth2ContextHolder
import java.time.Instant

/**
 * JWT Token 自定义配置
 *
 * 自定义 JWT Token 生成，添加额外的 claims：
 * - user_id / membership_id: 主体 ID（人类 = membership id；机器见下）
 * - tenant_id: 租户 ID（数据隔离用）
 * - space_id / tier / space_code: 空间信息（可选）
 *
 * ## P1 机器主体 token（client_credentials）
 *
 * 当 token 由 `client_credentials` grant 产生时（principal 不是 UiamUserDetails），
 * 原实现只打日志 "userId not found" 并跳过所有 claim，导致机器 token 是无身份的
 * 匿名 token。P1 改为：从 `RegisteredClient.clientSettings`（由
 * [net.uiam.protocol.oidc.repository.UiamRegisteredClientRepository] stash）
 * 读取 tenant_id + application_id，查服务账号 membership_id，然后 emit：
 * - principal_type = "machine"
 * - membership_id（服务账号的 membership id，供资源端加载角色）
 * - tenant_id（供 P0 的 SpaceContextFilter 做 JWT-tenant 绑定）
 * - azp / client_id（authorized party）
 *
 * ## P2 delegated token（token-exchange delegation）
 *
 * exchange delegation 产物（sub=用户、act=agent）走人类路径，但立即行为人是机器主体，
 * 故补发 `principal_type=machine` + `client_id`/`azp`（取自 act）——McpAccessGuard
 * （/mcp 准入 + 决策端点）据此对委托链执行 AIC 准入检查（GW-1 实测缺陷修复，
 * 见 GW0-NOTES §2.4-2）。普通人登录（无 act）不受影响；impersonation（无 act）
 * 保持 human 路径。
 *
 * @author UIAM Team
 * @since 2026-02-05
 * @updated 2026-07-17 P1: 机器主体 token claim + 清理调试 println
 * @updated 2026-09-05 GW-1: delegated token 补 principal_type/client_id/azp（AIC 门禁联动）
 */
@Configuration
open class JwtTokenCustomizerConfig @org.springframework.beans.factory.annotation.Autowired constructor(
    /** jOOQ DSL，用于查询服务账号 membership_id（P1 机器 token 分支）。 */
    private val dsl: DSLContext,
    /** Batch 2D：轻量级受保护资源登记表（未配置时维持兼容开放模式）。 */
    private val protectedResourceRegistry: ProtectedResourceRegistry
) {
    constructor(dsl: DSLContext) : this(dsl, ProtectedResourceRegistry())

    private val logger = LoggerFactory.getLogger(JwtTokenCustomizerConfig::class.java)

    /**
     * JWT Token 自定义器
     *
     * 在生成 JWT Token 时添加自定义 claims，并设置 client_id 到上下文。
     */
    @Bean
    open fun jwtTokenCustomizer(): OAuth2TokenCustomizer<JwtEncodingContext> {
        return OAuth2TokenCustomizer { context ->
            if (context.tokenType?.value ==
                org.springframework.security.oauth2.core.oidc.endpoint.OidcParameterNames.ID_TOKEN
            ) {
                // 006：id_token 补 sid/auth_time——end_session 的 id_token_hint 会话匹配依赖
                // sid（SAS createHash 同款编码）。op_session_id 由授权码签发时的装饰器打入
                // 授权记录（token 端点是后通道，无浏览器会话可取）。
                // /v1/login 直发的 id_token 无授权记录 → 不带 sid（合法：sid 为可选 claim）
                val opSessionId = context.authorization
                    ?.getAttribute<String>(net.uiam.protocol.oidc.service.SessionTrackingAuthorizationServiceDecorator.ATTR_OP_SESSION_ID)
                if (opSessionId != null) {
                    context.claims.claim("sid", net.uiam.protocol.oidc.service.SessionTrackingAuthorizationServiceDecorator.encodeSid(opSessionId))
                    context.authorization
                        ?.getAttribute<java.time.Instant>(net.uiam.protocol.oidc.service.SessionTrackingAuthorizationServiceDecorator.ATTR_OP_SESSION_CREATED)
                        ?.let { context.claims.claim("auth_time", it.epochSecond) }
                }
                return@OAuth2TokenCustomizer
            }
            if (context.tokenType?.value != OAuth2TokenType.ACCESS_TOKEN.value) {
                return@OAuth2TokenCustomizer
            }

            val jwt = context.getClaims()

            // jti（036）：SAS 默认不为 access token 生成 jti——没有它，Redis 黑名单
            // （token:blacklist:{jti}）对 /oidc/token 签发的 token 结构性空转，撤销无从落地。
            // 人类与机器 token 统一发 UUID jti；已被 SAS 赋值时不覆盖。
            if (jwt.build().claims.containsKey(org.springframework.security.oauth2.jwt.JwtClaimNames.JTI).not()) {
                jwt.claim(
                    org.springframework.security.oauth2.jwt.JwtClaimNames.JTI,
                    java.util.UUID.randomUUID().toString()
                )
            }

            // P0-2 / ADR-6：RFC 9449 DPoP 签发端绑定 —— 请求携带合法 DPoP 证明头时自动写入 cnf.jkt
            applyDpopConfirmationIfPresent(jwt)

            // client_id → OAuth2 上下文（应用级密钥选择）
            val clientId = extractClientId(context)
            if (clientId != null) {
                OAuth2ContextHolder.setContext(clientId)
            }

            // Batch 2D：DCR / 外部 MCP 客户端信任等级与 azp 发射 + 受保护资源登记表校验
            val registeredTrustLevel = runCatching { context.registeredClient }.getOrNull()
                ?.clientSettings
                ?.getSetting<String>(ClientTrustLevels.CLIENT_SETTING_KEY)
                ?.takeIf { it.isNotBlank() }

            // S091×008 + Batch 2D：RFC 8707 resource indicators → aud claim + 受保护资源登记表校验
            // Task 6 动态受保护资源：token 签发链路可能无 RequestContext 租户（M2M
            // client_credentials），从 RegisteredClient stash 的 clientSettings 补租户
            // （UiamRegisteredClientRepository 按 client 归属写入），使 agent 侧
            // agent_tool_providers 登记的动态资源可按租户命中。
            val clientBoundTenantId = runCatching {
                context.getRegisteredClient()?.clientSettings?.getSetting<Number>("uiam.tenant_id")?.toLong()
            }.getOrNull()
            val resourceIndicators = resolveResourceIndicators(context.authorization, context.getPrincipal())
            if (resourceIndicators.isNotEmpty()) {
                val requestedScopes = runCatching { context.authorizedScopes }.getOrNull() ?: emptySet()
                when (val eval = protectedResourceRegistry.evaluate(resourceIndicators, requestedScopes, registeredTrustLevel, clientBoundTenantId)) {
                    is ProtectedResourceEvaluation.Allowed -> {
                        if (eval.requireDpop && jwt.build().claims["cnf"] == null) {
                            throw org.springframework.security.oauth2.core.OAuth2AuthenticationException(
                                org.springframework.security.oauth2.core.OAuth2Error(
                                    "invalid_dpop_proof",
                                    "目标受保护资源要求 DPoP 证明绑定",
                                    null
                                )
                            )
                        }
                        jwt.audience(eval.resources)
                        eval.effectiveScopes?.let { narrowed ->
                            jwt.claim("scope", narrowed.sorted())
                        }
                    }
                    is ProtectedResourceEvaluation.Denied -> {
                        throw org.springframework.security.oauth2.core.OAuth2AuthenticationException(
                            org.springframework.security.oauth2.core.OAuth2Error(
                                eval.errorCode,
                                eval.description,
                                null
                            )
                        )
                    }
                }
            }

            val principal: Any? = context.getPrincipal()
            val actualPrincipal: Any? = when (principal) {
                is org.springframework.security.core.Authentication -> principal.principal
                else -> principal
            }

            // 人类主体路径：UiamUserDetails → user_id / membership_id / tenant_id
            val userId = resolveUserId(actualPrincipal, principal)
            if (userId != null) {
                customizeHumanToken(jwt, userId, principal)
            } else if (clientId != null) {
                // P1 机器主体路径：client_credentials，无 UiamUserDetails
                customizeMachineToken(jwt, clientId, context)
            } else {
                logger.debug("Token principal is neither human nor machine client; emitting default claims only")
            }

            // Batch 2D：若未由上游 Token Exchange 透传更高优先级归因，补发当前客户端的 azp 与 client_trust_level
            val builtClaims = jwt.build().claims
            if (clientId != null && !builtClaims.containsKey("azp")) {
                jwt.claim("azp", clientId)
            }
            if (registeredTrustLevel != null && !builtClaims.containsKey("client_trust_level")) {
                jwt.claim("client_trust_level", registeredTrustLevel)
            }
        }
    }

    /**
     * 人类主体 claim 装配（password grant / authorization_code / token-exchange）。
     *
     * tenant_id 从 Authentication.details 取；space 信息优先 RequestContext。
     * internal 可见性供测试直接断言 claim 形态（同 [applySocialClaims] 的测试路径）。
     */
    internal fun customizeHumanToken(
        jwt: org.springframework.security.oauth2.jwt.JwtClaimsSet.Builder,
        userId: String,
        principal: Any?
    ) {
        val overridePrincipalType = extractFromDetails(principal, "override_principal_type")
            ?.takeIf { it.isNotBlank() }

        // B9 外锚定执行令牌（如 workflow-runner / chat-session / preset-sync）消费端强制要求
        // user_id claim（uiam-embedded / tool-sandbox / plugin-sandbox），即便 subject_token
        // 来自 M2M client_credentials（subject_is_agent=true）也必须发射服务主体 user_id；
        // 非 B9 自主 Agent-to-Agent 委托仍维持不发射人类 user_id。
        val subjectIsAgent = extractFromDetails(principal, "subject_is_agent") == "true"
        if (!subjectIsAgent || overridePrincipalType != null) {
            jwt.claim("user_id", userId)
        }
        jwt.claim("membership_id", userId)
        extractFromDetails(principal, "subject_agent_id")?.takeIf { it.isNotBlank() }?.let {
            jwt.claim("subject_agent_id", it)
        }

        // 人类主体补发 membership_uuid（UUIDv7，与 /admv1/users、/v1/login 外部契约同域；
        // 保留 user_id / membership_id 内部雪花 id 不破坏存量消费方与 UIAM 自身解析）。
        // 外锚定执行令牌（如 workflow-runner/chat-session）不发人类 membership_uuid。
        if (overridePrincipalType == null) {
            val membershipUuid = extractFromDetails(principal, "membership_uuid")
                ?.takeIf { it.isNotBlank() }
                ?: userId.toLongOrNull()?.let { findMembershipUuid(it) }
            if (!membershipUuid.isNullOrBlank()) {
                jwt.claim("membership_uuid", membershipUuid)
            }
        }

        // 014：身份自然键（外部资源方身份锚点）。
        // 主体 UiamUserDetails 携带时才发 claim——identifier-only 账号不发，不报错。
        val humanPrincipal = (principal as? org.springframework.security.core.Authentication)?.principal ?: principal
        val uiamPrincipal = humanPrincipal as? net.uiam.authn.domain.UiamUserDetails
        uiamPrincipal?.let { details ->
            details.phone?.takeIf { it.isNotBlank() }?.let { jwt.claim("phone", it) }
            details.email?.takeIf { it.isNotBlank() }?.let { jwt.claim("email", it) }
        }

        // tenant_id：B9 外锚定执行令牌若策略允许 external_tenant_id，优先发射外部租户标识
        // （如 SaaS 租户 UUID，同时强制附带 external_execution=true，由 UIAM 自身资源端拒收）；
        // 其余场景优先 Authentication.details，回退 UiamUserDetails。
        val externalTenantId = extractFromDetails(principal, "external_tenant_id")
            ?.takeIf { it.isNotBlank() }
        val tenantId = externalTenantId
            ?: extractFromDetails(principal, "tenant_id")
            ?: uiamPrincipal?.tenantId
        if (!tenantId.isNullOrBlank()) {
            jwt.claim("tenant_id", tenantId)
        }

        // tenant_code：优先 RequestContext snapshot（已由 SpaceContextFilter 解析并缓存），
        // 回退 Authentication.details（部分 auth provider 会塞这里），再回退主体
        val snapshotForTenantCode = runCatching { RequestContext.getSnapshot() }.getOrNull()
        val tenantCode = snapshotForTenantCode?.tenantCode?.takeIf { it.isNotBlank() }
            ?: extractFromDetails(principal, "tenant_code")
            ?: uiamPrincipal?.tenantCode?.takeIf { it.isNotBlank() }
        if (!tenantCode.isNullOrBlank()) {
            jwt.claim("tenant_code", tenantCode)
        }

        // P2: RFC 8693 act claim（委托链）。当 token 由 token-exchange 产生时，
        // provider 在 subject auth 的 details 里塞 act map（含 actor 的 sub/client_id）。
        // customizeHumanToken 把它原样发到 JWT，让资源端能识别"谁在代表用户"。
        // 注意：必须走 extractRawFromDetails 保持 RFC 8693 §4.3 的嵌套 object 形态——
        // 曾用 extractFromDetails（toString）把 map 压成字符串（GW-0 缺陷），
        // 资源端 `claims["act"] as? Map` 全部失效，x-uiam-actor 注入头永不出现。
        val act = extractRawFromDetails(principal, "act")
        if (act != null) {
            jwt.claim("act", act)
        }

        // B9 外锚定执行令牌分支 vs GW-1 通用委托分支：
        // 命中受信任客户端策略的外部执行标记（workflow-runner / chat-session / preset-sync）
        // 优先发射策略裁决的 principal_type，并强制写入 external_execution=true；
        // 其余委托（act 存在）维持 GW-1 语义：principal_type=machine + client_id/azp。
        if (overridePrincipalType != null) {
            jwt.claim("principal_type", overridePrincipalType)
            jwt.claim(
                net.uiam.protocol.oidc.authentication.TokenExchangeClaimPolicy.EXTERNAL_EXECUTION_CLAIM,
                true
            )
            // Batch 2A：B9 外锚定执行令牌与 Broker target_agent_uuid 叠加时，同步写入数字员工身份与自主度供执行面审计
            extractFromDetails(principal, "agent_id")?.takeIf { it.isNotBlank() }?.let { jwt.claim("agent_id", it) }
            extractFromDetails(principal, "aic")?.takeIf { it.isNotBlank() }?.let { jwt.claim("aic", it) }
            extractFromDetails(principal, "autonomy_level")?.takeIf { it.isNotBlank() }?.let { jwt.claim("autonomy_level", it) }
            extractFromDetails(principal, "hosted_by")?.takeIf { it.isNotBlank() }?.let { jwt.claim("hosted_by", it) }
            if (act is Map<*, *>) {
                val actingClientId = act["client_id"]?.toString() ?: act["sub"]?.toString()
                if (actingClientId != null) {
                    jwt.claim("client_id", actingClientId)
                    jwt.claim("azp", actingClientId)
                }
            }
        } else if (act is Map<*, *>) {
            val agentId = extractFromDetails(principal, "agent_id")
                ?: act["agent_id"]?.toString()
            val aic = extractFromDetails(principal, "aic")
                ?: act["aic"]?.toString()
            val autonomyLevel = extractFromDetails(principal, "autonomy_level")
                ?: act["autonomy_level"]?.toString()
            val hostedBy = extractFromDetails(principal, "hosted_by")
                ?: act["hosted_by"]?.toString()
            val delegationMode = extractFromDetails(principal, "delegation_mode") ?: "delegated"
            // P1-A + Batch 2A：已登记 Agent（含 Broker 托管型）委托令牌保留 principal_type=agent + agent_id + aic + autonomy_level + hosted_by + delegation_mode
            if (!agentId.isNullOrBlank()) {
                jwt.claim("principal_type", "agent")
                jwt.claim("agent_id", agentId)
                aic?.takeIf { it.isNotBlank() }?.let { jwt.claim("aic", it) }
                autonomyLevel?.takeIf { it.isNotBlank() }?.let { jwt.claim("autonomy_level", it) }
                hostedBy?.takeIf { it.isNotBlank() }?.let { jwt.claim("hosted_by", it) }
                jwt.claim("delegation_mode", delegationMode)
            } else {
                jwt.claim("principal_type", "machine")
            }
            val actingClientId = act["client_id"]?.toString() ?: act["sub"]?.toString()
            if (actingClientId != null) {
                jwt.claim("client_id", actingClientId)
                jwt.claim("azp", actingClientId)
            }
        }

        // Batch 2A（Agent-as-a-Tool / Codex 外部调用归因）：透传上游外部调用方 client_id 与信任等级
        extractFromDetails(principal, "caller_client_id")?.takeIf { it.isNotBlank() }?.let {
            jwt.claim("caller_client_id", it)
        }
        extractFromDetails(principal, "client_trust_level")?.takeIf { it.isNotBlank() }?.let {
            jwt.claim("client_trust_level", it)
        }

        // B9 受控扩展 claims（如 run_uuid / session_uuid / trace_id），二次防御过滤保留安全键
        val extraClaims = extractRawFromDetails(principal, "extra_claims") as? Map<*, *>
        if (extraClaims != null) {
            for ((k, v) in extraClaims) {
                val key = k?.toString()?.takeIf { it.isNotBlank() } ?: continue
                if (key in net.uiam.protocol.oidc.authentication.TokenExchangeClaimPolicy.RESERVED_CLAIMS) {
                    continue
                }
                if (key == "tenant_id") continue
                val value = v?.toString()?.takeIf { it.isNotBlank() } ?: continue
                jwt.claim(key, value)
            }
        }

        // P5: audience 闭环——exchange 请求显式指定 audience 时 emit 到 aud claim
        applyExchangeAudience(jwt, principal)

        // P2: 交集后的权限集合（delegation 模式下 app ∩ user；impersonation 下 = user 权限）。
        // provider 把 exchangeToken 的结果塞进 details，这里 emit 到 JWT。
        val exchangePermissions = extractFromDetails(principal, "exchange_permissions")
        if (exchangePermissions != null) {
            jwt.claim("permissions", exchangePermissions)
        }

        // space 信息：RequestContext（filter chain）> principal.details > agent_space_id
        val snapshot = runCatching { RequestContext.getSnapshot() }.getOrNull()
        val spaceId = snapshot?.spaceId?.toString()
            ?: extractFromDetails(principal, "space_id")
            ?: extractFromDetails(principal, "agent_space_id")
        val tier = snapshot?.spaceTier ?: extractFromDetails(principal, "tier")
        val spaceCode = snapshot?.spaceCode ?: extractFromDetails(principal, "space_code")

        if (spaceId != null) jwt.claim("space_id", spaceId)
        if (tier != null) jwt.claim("tier", tier)
        if (spaceCode != null) jwt.claim("space_code", spaceCode)

        // 社交登录通道 claims（openid/unionid/identity_uuid）
        applySocialClaims(jwt, principal)

        // sub：UserDetails.username 或字符串主体
        val username = when (principal) {
            is org.springframework.security.core.Authentication -> {
                val p = principal.principal
                when (p) {
                    is org.springframework.security.core.userdetails.UserDetails -> p.username
                    is String -> p
                    else -> null
                }
            }
            is org.springframework.security.core.userdetails.UserDetails -> principal.username
            is String -> principal
            else -> null
        }
        if (username != null) {
            jwt.claim("sub", username)
        }
        logger.debug("Human token customized: userId={}, tenantId={}, spaceId={}", userId, tenantId, spaceId)
    }

    /**
     * 社交登录通道 claims（P1-3，资源方首登匹配依赖）：
     * TokenServiceImpl 将 openid/unionid/identity_uuid 放进 Authentication.details，此处发到 JWT。
     * sub 保持 username（SAS principal 语义），identity uuid 用独立 identity_uuid claim。
     */
    fun applySocialClaims(
        jwt: org.springframework.security.oauth2.jwt.JwtClaimsSet.Builder,
        principal: Any?,
    ) {
        extractFromDetails(principal, "openid")?.let { jwt.claim("openid", it) }
        extractFromDetails(principal, "unionid")?.let { jwt.claim("unionid", it) }
        extractFromDetails(principal, "identity_uuid")?.let { jwt.claim("identity_uuid", it) }
    }

    /**
     * 机器主体 claim 装配（P1：client_credentials）。
     *
     * 从 RegisteredClient.clientSettings 读 tenant_id + application_id，
     * 查服务账号 membership_id，emit 机器身份 claim。
     */
    private fun customizeMachineToken(
        jwt: org.springframework.security.oauth2.jwt.JwtClaimsSet.Builder,
        clientId: String,
        context: JwtEncodingContext
    ) {
        val clientSettings = runCatching { context.getRegisteredClient()?.clientSettings }.getOrNull()
        val tenantId = clientSettings?.getSetting<Number>("uiam.tenant_id")?.toLong()
        val applicationId = clientSettings?.getSetting<Number>("uiam.application_id")?.toLong()
        val isMachine = clientSettings?.getSetting<Boolean>("uiam.is_machine") == true

        if (tenantId == null || applicationId == null) {
            logger.warn("Machine token for clientId={} missing clientSettings (tenant_id/application_id); emitting minimal claims", clientId)
            jwt.claim("azp", clientId)
            return
        }

        // P5: AIC 非 REGISTERED 的 agent 应用 fail-closed（spec §7 #2）
        assertAicRegistered(applicationId)

        // 查服务账号 membership_id（跨租户确定性查询，一个 app 对应一个 SA）
        val membershipId = findServiceAccountMembershipId(applicationId)

        // P6 + P1-A：application 有 agent 登记行时，机器 token 升级为 agent 主体并裁剪 TTL
        val agentRow = findAgentRegistration(applicationId)
        applyAgentClaims(jwt, agentRow, isMachine)
        val effectiveTtl = agentRow?.effectiveMaxTokenTtlSeconds
        if (effectiveTtl != null && effectiveTtl > 0) {
            val clientTtl = context.getRegisteredClient()?.tokenSettings?.accessTokenTimeToLive?.seconds
            val capped = if (clientTtl != null && clientTtl > 0L) minOf(clientTtl, effectiveTtl.toLong()) else effectiveTtl.toLong()
            jwt.expiresAt(Instant.now().plusSeconds(capped))
        }
        jwt.claim("azp", clientId)
        jwt.claim("client_id", clientId)
        jwt.claim("tenant_id", tenantId.toString())

        // 查 tenant_code 并 emit（供资源端做 join key）
        val tenantCode = findTenantCode(tenantId)
        if (!tenantCode.isNullOrBlank()) {
            jwt.claim("tenant_code", tenantCode)
        }

        if (membershipId != null) {
            jwt.claim("membership_id", membershipId.toString())
        }
        logger.debug(
            "Machine token customized: clientId={}, tenantId={}, tenantCode={}, membershipId={}, isMachine={}",
            clientId, tenantId, tenantCode, membershipId, isMachine
        )
    }

    /**
     * 查服务账号的 membership_id（P1 机器 token 分支用）。
     *
     * 一个 M2M application 对应一个 `member_type=SERVICE_ACCOUNT` 的 membership。
     * 这是确定性查询（不依赖 tenant 过滤），故用 runWithoutTenantFilter。
     */
    private fun findServiceAccountMembershipId(applicationId: Long): Long? {
        return runCatching {
            runWithoutTenantFilter {
                val im = IdentityMemberships.IDENTITY_MEMBERSHIPS
                dsl.select(im.ID)
                    .from(im)
                    .where(im.APPLICATION_ID.eq(applicationId))
                    .and(im.MEMBER_TYPE.`in`(MembershipEntity.MACHINE_MEMBER_TYPES))
                    .and(im.STATUS.eq(1))
                    .and(im.DELETED_AT.isNull)
                    .fetchOne(im.ID)
            }
        }.getOrNull()
    }

    /** P6 + P1-A：identity_agent_identities 登记行投影（agent claim 装配输入）。 */
    internal data class AgentRegistrationRow(
        val agentUuid: String,
        val aic: String?,
        val spaceId: Long? = null,
        val autonomyLevel: String? = null,
        val effectiveMaxTokenTtlSeconds: Int? = null
    )

    /**
     * 查 application 的 agent 登记行（P6 + P1-A 机器 token 分支用）。
     *
     * 登记行存在 → 机器 token 升级为 agent 主体（principal_type=agent + agent_id + aic + autonomy_level + space_id）。
     */
    internal fun findAgentRegistration(applicationId: Long): AgentRegistrationRow? {
        return runCatching {
            runWithoutTenantFilter {
                val t = IdentityAgentIdentities.IDENTITY_AGENT_IDENTITIES
                val tpl = AgentTemplates.AGENT_TEMPLATES
                dsl.select(t.UUID, t.AIC, t.SPACE_ID, t.AUTONOMY_LEVEL, t.MAX_TOKEN_TTL_OVERRIDE, tpl.MAX_TOKEN_TTL_SECONDS)
                    .from(t)
                    .leftJoin(tpl).on(t.TEMPLATE_ID.eq(tpl.ID))
                    .where(t.APPLICATION_ID.eq(applicationId))
                    .and(t.DELETED_AT.isNull)
                    .limit(1)
                    .fetchOne {
                        val effectiveTtl = listOfNotNull(
                            it[tpl.MAX_TOKEN_TTL_SECONDS],
                            it[t.MAX_TOKEN_TTL_OVERRIDE]
                        ).filter { ttl -> ttl > 0 }.minOrNull()
                        AgentRegistrationRow(
                            agentUuid = it[t.UUID],
                            aic = it[t.AIC],
                            spaceId = it[t.SPACE_ID],
                            autonomyLevel = it[t.AUTONOMY_LEVEL],
                            effectiveMaxTokenTtlSeconds = effectiveTtl
                        )
                    }
            }
        }.getOrNull()
    }

    /**
     * P5 + 2A Agent 生命周期与 AIC 状态签发守卫（fail-closed）：
     * - 无登记行 = 普通 M2M 应用，放行；
     * - `lifecycle_status != ACTIVE`（SUSPENDED / RETIRED / ORPHANED）→ 拒绝签发新 token；
     * - `aic` 非空时，`aic_status != REGISTERED` → 拒绝签发；
     * - `aic` 为空（无 AIC 的企业数字员工）时，`PENDING` 放行，`SUSPENDED`/`REVOKED`/`REJECTED` 仍拒。
     */
    internal fun assertAicRegistered(applicationId: Long) {
        runWithoutTenantFilter {
            val t = IdentityAgentIdentities.IDENTITY_AGENT_IDENTITIES
            val row = dsl.select(t.AIC, t.AIC_STATUS, t.LIFECYCLE_STATUS)
                .from(t)
                .where(t.APPLICATION_ID.eq(applicationId))
                .and(t.DELETED_AT.isNull)
                .fetchOne() ?: return@runWithoutTenantFilter

            val aic = row[t.AIC]?.takeIf { it.isNotBlank() }
            val aicStatus = row[t.AIC_STATUS]
            val lifecycle = row[t.LIFECYCLE_STATUS]?.takeIf { it.isNotBlank() } ?: "ACTIVE"

            if (lifecycle != "ACTIVE") {
                logger.warn("Machine token denied: applicationId={} lifecycle_status={}", applicationId, lifecycle)
                throwError(
                    ErrorCodeEnum.AGENT_LIFECYCLE_INVALID,
                    "Agent lifecycle status ($lifecycle) does not permit token issuance"
                )
            }
            val aicBlocked = if (aic != null) {
                aicStatus != "REGISTERED"
            } else {
                aicStatus != null && aicStatus != "REGISTERED" && aicStatus != "PENDING"
            }
            if (aicBlocked) {
                logger.warn("Machine token denied: applicationId={} aic_status={}", applicationId, aicStatus)
                throwError(ErrorCodeEnum.AGENT_AIC_STATUS_INVALID, "Agent AIC status does not permit token issuance")
            }
        }
    }

    /**
     * 按 membership 内部主键反查对外 UUIDv7（人类令牌补发 `membership_uuid` claim 用）。
     * 与 [findServiceAccountMembershipId] 同样在 `runWithoutTenantFilter` 中执行（主键确定性查询）。
     */
    internal fun findMembershipUuid(membershipId: Long): String? {
        return runCatching {
            runWithoutTenantFilter {
                val im = IdentityMemberships.IDENTITY_MEMBERSHIPS
                dsl.select(im.UUID)
                    .from(im)
                    .where(im.ID.eq(membershipId))
                    .and(im.DELETED_AT.isNull)
                    .fetchOne(im.UUID)
            }
        }.getOrNull()
    }

    /**
     * 查租户 code（机器 token 分支用）。
     *
     * 与 [findServiceAccountMembershipId] 同样在 runWithoutTenantFilter 中执行，
     * 因为机器 token 签发时 RequestContext 通常未绑定 tenant。
     */
    private fun findTenantCode(tenantId: Long): String? {
        return runCatching {
            runWithoutTenantFilter {
                val t = net.uiam.db.tables.TenantTenants.TENANT_TENANTS
                dsl.select(t.CODE)
                    .from(t)
                    .where(t.ID.eq(tenantId))
                    .and(t.DELETED_AT.isNull)
                    .fetchOne(t.CODE)
            }
        }.getOrNull()
    }

    /**
     * 解析人类主体的 user_id（membership id）。
     * 优先 UiamUserDetails.userId，回退 Authentication.details["user_id"]。
     */
    private fun resolveUserId(actualPrincipal: Any?, principal: Any?): String? {
        if (actualPrincipal is UiamUserDetails) {
            return actualPrincipal.userId
        }
        if (principal is org.springframework.security.core.Authentication) {
            return extractFromDetails(principal, "user_id")
        }
        return null
    }

    /**
     * 从 Authentication.details（Map）取字符串值。
     */
    private fun extractFromDetails(principal: Any?, key: String): String? =
        extractRawFromDetails(principal, key)?.toString()

    /**
     * 从 Authentication.details（Map）取原始值（不做 toString）。
     *
     * act 等结构化 claim（RFC 8693 object）必须走这里保持 Map 形态；
     * 字符串型 claim 走 [extractFromDetails]。
     */
    private fun extractRawFromDetails(principal: Any?, key: String): Any? {
        if (principal !is org.springframework.security.core.Authentication) return null
        val details = principal.details
        if (details is Map<*, *>) {
            return details[key]
        }
        return null
    }

    /**
     * 从 JwtEncodingContext 中提取 client_id。
     */
    private fun extractClientId(context: JwtEncodingContext): String? {
        return runCatching { context.getRegisteredClient()?.clientId }.getOrNull()
    }

    companion object {
        /**
         * P6 agent 主体 claim 装配（spec K.1.3）。
         *
         * 登记行存在 → principal_type="agent" + agent_id（登记行 uuid）+ aic（非空时）；
         * 无登记行 → 维持 P1 语义：isMachine ? "machine" : "client"。
         */
        @JvmStatic
        internal fun applyAgentClaims(
            jwt: org.springframework.security.oauth2.jwt.JwtClaimsSet.Builder,
            agentRow: AgentRegistrationRow?,
            isMachine: Boolean
        ) {
            jwt.claim("principal_type", when {
                agentRow != null -> "agent"
                isMachine -> "machine"
                else -> "client"
            })
            if (agentRow != null) {
                jwt.claim("agent_id", agentRow.agentUuid)
                jwt.claim("delegation_mode", "autonomous")
                agentRow.aic?.let { jwt.claim("aic", it) }
                agentRow.autonomyLevel?.takeIf { it.isNotBlank() }?.let { jwt.claim("autonomy_level", it) }
                agentRow.spaceId?.takeIf { it > 0L }?.let { jwt.claim("space_id", it.toString()) }
            }
        }

        /**
         * P5 audience 闭环（spec §7 #1）：exchange provider 把请求的 audience 参数以
         * List<String> 放进 Authentication.details["audience"]，此处 emit 为 aud claim
         * （RFC 8707 resource 语义：显式请求的受众覆盖 SAS 默认的 clientId 受众）。
         */
        @JvmStatic
        internal fun applyExchangeAudience(
            jwt: org.springframework.security.oauth2.jwt.JwtClaimsSet.Builder,
            principal: Any?
        ) {
            if (principal !is org.springframework.security.core.Authentication) return
            val details = principal.details
            if (details !is Map<*, *>) return
            val audience = details["audience"] as? Collection<*> ?: return
            if (audience.isEmpty()) return
            jwt.claim("aud", audience.map { it.toString() })
        }

        /**
         * RFC 8707 resource indicators 解析（S091×008 补洞，UTIS v1 验收 follow-up A）：
         * authorize/password 通道走 [ResourceIndicators.fromAuthorization]（授权记录）；
         * token-exchange 无授权记录 → 兜底读 principal details["resource_indicators"]
         * （provider 从 resource 参数解析规范化后写入）。授权记录优先，两者皆缺 → 空表
         * （SAS 默认 aud=client_id，存量行为零破坏）。
         */
        @JvmStatic
        internal fun resolveResourceIndicators(authorization: org.springframework.security.oauth2.server.authorization.OAuth2Authorization?, principal: Any?): List<String> {
            val fromAuthorization = ResourceIndicators.fromAuthorization(authorization)
            if (fromAuthorization.isNotEmpty()) return fromAuthorization
            if (principal !is org.springframework.security.core.Authentication) return emptyList()
            val details = principal.details as? Map<*, *> ?: return emptyList()
            val raw = details["resource_indicators"] as? Collection<*> ?: return emptyList()
            return raw.map { it.toString() }.filter { it.isNotBlank() }
        }

        private val dpopTokenEndpointJtis = java.util.concurrent.ConcurrentHashMap<String, Long>()

        /**
         * RFC 9449 DPoP 签发端绑定：检查当前 HTTP 请求是否携带合法 `DPoP` 证明头，
         * 完整校验 typ / jwk 签名 / htm / htu / iat(±300s) / jti 防重放；非法证明直接拒绝签发（fail-closed）。
         */
        @JvmStatic
        internal fun applyDpopConfirmationIfPresent(
            jwt: org.springframework.security.oauth2.jwt.JwtClaimsSet.Builder
        ) {
            val attrs = org.springframework.web.context.request.RequestContextHolder.getRequestAttributes()
                as? org.springframework.web.context.request.ServletRequestAttributes ?: return
            val request = attrs.request
            val dpopHeader = request.getHeader("DPoP")?.trim()?.takeIf { it.isNotEmpty() } ?: return

            fun rejectDpop(desc: String): Nothing {
                throw org.springframework.security.oauth2.core.OAuth2AuthenticationException(
                    org.springframework.security.oauth2.core.OAuth2Error("invalid_dpop_proof", desc, null)
                )
            }

            val jws = runCatching { com.nimbusds.jose.JWSObject.parse(dpopHeader) }.getOrNull()
                ?: rejectDpop("Malformed DPoP proof JWT")
            if (!"dpop+jwt".equals(jws.header.type?.type, ignoreCase = true)) {
                rejectDpop("DPoP typ must be dpop+jwt")
            }
            val jwk = jws.header.jwk ?: rejectDpop("DPoP header missing jwk")
            val verified = runCatching {
                when (jwk) {
                    is com.nimbusds.jose.jwk.ECKey -> jws.verify(com.nimbusds.jose.crypto.ECDSAVerifier(jwk))
                    is com.nimbusds.jose.jwk.RSAKey -> jws.verify(com.nimbusds.jose.crypto.RSASSAVerifier(jwk))
                    else -> false
                }
            }.getOrDefault(false)
            if (!verified) rejectDpop("DPoP signature verification failed")

            val payload = jws.payload.toJSONObject()
            val htm = payload["htm"]?.toString()
            if (htm.isNullOrBlank() || !request.method.equals(htm, ignoreCase = true)) {
                rejectDpop("DPoP htm mismatch")
            }
            val htu = payload["htu"]?.toString()?.substringBefore('?')
            val reqUri = request.requestURL?.toString()?.substringBefore('?')
            if (htu.isNullOrBlank() || (!reqUri.isNullOrBlank() && htu != reqUri)) {
                rejectDpop("DPoP htu mismatch")
            }
            val iat = (payload["iat"] as? Number)?.toLong() ?: rejectDpop("DPoP missing iat")
            val nowSec = java.time.Instant.now().epochSecond
            if (kotlin.math.abs(nowSec - iat) > 300L) {
                rejectDpop("DPoP proof expired")
            }
            val jti = payload["jti"]?.toString()?.takeIf { it.isNotBlank() } ?: rejectDpop("DPoP missing jti")
            dpopTokenEndpointJtis.entries.removeIf { it.value < nowSec - 300L }
            if (dpopTokenEndpointJtis.putIfAbsent(jti, nowSec) != null) {
                rejectDpop("DPoP jti replay detected")
            }

            val thumbprint = runCatching { jwk.computeThumbprint().toString() }.getOrNull()
                ?: rejectDpop("Failed to compute DPoP JWK thumbprint")
            jwt.claim("cnf", mapOf("jkt" to thumbprint))
        }
    }
}
