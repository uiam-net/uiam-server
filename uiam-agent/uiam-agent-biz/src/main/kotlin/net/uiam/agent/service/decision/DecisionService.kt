package net.uiam.agent.service.decision

import org.slf4j.LoggerFactory
import org.springframework.beans.factory.ObjectProvider
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken
import org.springframework.stereotype.Service
import tools.jackson.core.type.TypeReference
import tools.jackson.databind.ObjectMapper
import net.uiam.agent.approval.service.AgentActionApprovalService
import net.uiam.agent.approval.service.MandateVerifyResult
import net.uiam.agent.immunity.AgentAnomalyDetector
import net.uiam.agent.repository.AgentIdentityRepository
import net.uiam.agent.security.DecisionProperties
import net.uiam.agent.security.McpAccessGuard
import net.uiam.agent.security.McpSecurityProperties
import net.uiam.agent.security.TenantRefResolver
import net.uiam.agent.service.ToolAuthorization
import net.uiam.agent.service.ToolAuthorizationService
import net.uiam.audit.domain.entity.AuditLogEntity
import net.uiam.audit.domain.enums.AuditResultEnum
import net.uiam.audit.domain.enums.AuditTypeEnum
import net.uiam.audit.service.AuditSubjectResolver
import net.uiam.audit.service.IAuditLogService
import net.uiam.authz.domain.enums.RemediationTypeEnum
import net.uiam.authz.domain.model.AuthorizationDecision
import net.uiam.authz.domain.model.AuthorizationRequest
import net.uiam.authz.domain.model.ResourceDescriptor
import net.uiam.authz.domain.model.SubjectDescriptor
import net.uiam.authz.service.IPolicyDecisionService
import net.uiam.core.context.RequestContext
import net.uiam.core.repository.MembershipRepository
import java.util.UUID

/**
 * 网关决策端点核心（/v1/decisions，spec §6 决策流水线）。
 *
 * 端点位于标准 JWT 过滤链之后：SecurityContext 中的 authentication 应为
 * [JwtAuthenticationToken]（authorities 已被 converter 按 permissions claim 裁剪）。
 * decide() 只读 SecurityContext，不自己解码 JWT；authentication 非
 * JwtAuthenticationToken 视为匿名逃逸，401 TOKEN_MISSING 兜底（防御）。
 *
 * 流水线六步（顺序即优先级，全程 fail-closed）：
 * 1. 令牌层兜底（过滤链已验签，此处只防匿名逃逸）
 * 2. resource indicator：x-uiam-resource 头 > 路径前缀映射 > 默认 uiam-mcp
 * 3. 主体准入（aud + AIC/生命周期，复用 McpAccessGuard，原因码透传）
 * 4. 目标解析：仅 tools/call 做工具级；解析失败一律回落令牌级（上游会再拒绝）
 * 5. 权限判定（ToolAuthorizationService，与工具执行共享同一判定语义）
 * 6. 审计（结构化日志，GW-1 零 schema）+ 返回（allow 输出注入头）
 */
@Service
open class DecisionService(
    private val mcpAccessGuard: McpAccessGuard,
    private val toolAuthorizationService: ToolAuthorizationService,
    private val tenantRefResolver: TenantRefResolver,
    private val decisionProperties: DecisionProperties,
    private val mcpSecurityProperties: McpSecurityProperties,
    private val objectMapper: ObjectMapper,
    private val auditLogServiceProvider: ObjectProvider<IAuditLogService>? = null,
    private val auditSubjectResolverProvider: ObjectProvider<AuditSubjectResolver>? = null,
    private val policyDecisionServiceProvider: ObjectProvider<IPolicyDecisionService>? = null,
    private val approvalServiceProvider: ObjectProvider<AgentActionApprovalService>? = null,
    private val anomalyDetectorProvider: ObjectProvider<AgentAnomalyDetector>? = null,
    private val agentIdentityRepositoryProvider: ObjectProvider<AgentIdentityRepository>? = null,
    private val membershipRepositoryProvider: ObjectProvider<MembershipRepository>? = null
) {

    companion object {
        const val HEADER_DECISION_ID = "x-uiam-decision-id"
        const val HEADER_TENANT = "x-uiam-tenant"
        const val HEADER_SUBJECT = "x-uiam-subject"
        const val HEADER_PRINCIPAL_TYPE = "x-uiam-principal-type"
        const val HEADER_ACTOR = "x-uiam-actor"
        const val HEADER_ACT_CHAIN = "x-uiam-act-chain"
        const val HEADER_AGENT_ID = "x-uiam-agent-id"
        const val HEADER_AUTONOMY_LEVEL = "x-uiam-autonomy-level"
        const val HEADER_DELEGATION_MODE = "x-uiam-delegation-mode"
    }

    private val auditLogger = LoggerFactory.getLogger("UIAM_DECISION_AUDIT")

    /** 决策入口：生成唯一 decisionId，执行流水线并写结构化审计日志。 */
    open fun decide(input: DecisionInput): DecisionResult {
        val decisionId = UUID.randomUUID().toString()
        val startedAt = System.nanoTime()
        val (result, indicator) = pipeline(input, decisionId)
        audit(decisionId, input, result, indicator, startedAt)
        return result
    }

    /** 返回（决策结果, 已解析 resource indicator）：indicator 供审计行记录解析终值。 */
    private fun pipeline(input: DecisionInput, decisionId: String): Pair<DecisionResult, String?> {
        // 1) 令牌层：SecurityContext 必须是 JwtAuthenticationToken（/v1/decisions 在 SecurityConfig
        //    为 authenticated，失效 token 已被过滤链 401；此处兜底防匿名逃逸）
        val auth = SecurityContextHolder.getContext().authentication
        val jwtAuth = auth as? JwtAuthenticationToken
            ?: return deny(decisionId, 401, "TOKEN_MISSING", null) to null
        val jwt = jwtAuth.token

        // 2) resource indicator：x-uiam-resource 头 > 路径前缀映射 > 默认 uiam-mcp（fail-closed 默认值）
        val indicator = input.resourceHeader?.takeIf { it.isNotBlank() }
            ?: decisionProperties.resolveIndicator(input.originalPath)
            ?: mcpSecurityProperties.resourceIndicator

        // 3) 主体准入（aud + AIC/生命周期），原因码透传
        mcpAccessGuard.check(jwt, indicator)?.let { return deny(decisionId, 403, it, null) to indicator }

        // 4) 目标解析：仅 tools/call 做工具级；解析失败一律回落令牌级（上游会再拒绝）
        val toolCall = parseToolsCall(input.body)
        val toolName = toolCall?.first
        val actionArgs = toolCall?.second ?: emptyMap()

        // 5) 权限判定（P1-B：优先走统一分层 PDP；无 PDP bean 时回退本地判定以兼容单测）
        if (toolName != null) {
            val tenantId = RequestContext.getTenantId()
                ?: return deny(decisionId, 403, "TENANT_MISSING", toolName) to indicator
            val authorities = jwtAuth.authorities
            val toolAuthz = toolAuthorizationService.evaluate(tenantId, toolName, authorities)
            val pdp = runCatching { policyDecisionServiceProvider?.ifAvailable }.getOrNull()
            if (pdp != null) {
                val actionCode = when (toolAuthz) {
                    is ToolAuthorization.Allowed -> toolAuthz.tool.requiredPermission?.takeIf { it.isNotBlank() } ?: toolName
                    is ToolAuthorization.Denied -> {
                        if (toolAuthz.reason == ToolAuthorizationService.REASON_TOOL_NOT_FOUND ||
                            toolAuthz.reason == ToolAuthorizationService.REASON_TOOL_DISABLED
                        ) {
                            return deny(decisionId, 403, toolAuthz.reason, toolName) to indicator
                        }
                        toolName
                    }
                }
                val pdpDecision = evaluateWithUnifiedPdp(pdp, jwt, tenantId, toolName, actionCode, actionArgs, authorities.mapNotNull { it.authority }, input.bizRef)
                val extraData = pdpDecision.obligations + pdpDecision.remediationData
                return when (pdpDecision.remediation) {
                    RemediationTypeEnum.ALLOW -> allow(decisionId, jwt, tenantId, toolName, pdpDecision.obligations) to indicator
                    RemediationTypeEnum.BUDGET_EXCEEDED -> deny(
                        decisionId, 429, pdpDecision.reasonCode ?: "BUDGET_EXCEEDED", toolName,
                        remediation = RemediationTypeEnum.BUDGET_EXCEEDED.name,
                        remediationData = extraData
                    ) to indicator
                    RemediationTypeEnum.APPROVAL_REQUIRED -> {
                        val approvalSvc = runCatching { approvalServiceProvider?.ifAvailable }.getOrNull()
                        val mandateTok = input.mandateToken?.takeIf { it.isNotBlank() }
                        if (mandateTok != null && approvalSvc != null) {
                            when (approvalSvc.verifyAndConsumeMandate(tenantId, mandateTok, toolName, actionArgs)) {
                                MandateVerifyResult.VALID_CONSUMED -> allow(decisionId, jwt, tenantId, toolName, pdpDecision.obligations) to indicator
                                MandateVerifyResult.ARGS_MISMATCH -> deny(decisionId, 403, "MANDATE_ARGS_MISMATCH", toolName, RemediationTypeEnum.DENY.name) to indicator
                                MandateVerifyResult.INVALID_OR_EXPIRED -> deny(decisionId, 403, "MANDATE_INVALID_OR_EXPIRED", toolName, RemediationTypeEnum.DENY.name) to indicator
                            }
                        } else {
                            val humanMembershipId = jwt.claims["membership_id"]?.toString()?.toLongOrNull()
                                ?: jwt.claims["user_id"]?.toString()?.toLongOrNull() ?: 0L
                            val humanMembershipUuid = jwt.claims["membership_uuid"]?.toString() ?: jwt.subject.orEmpty()
                            val actMap = parseAct(jwt.claims["act"])
                            val agentUuid = jwt.claims["agent_id"]?.toString()
                                ?: actMap?.get("agent_id")?.toString()
                            val agent = agentUuid?.let { runCatching { agentIdentityRepositoryProvider?.ifAvailable?.findByUuid(it) }.getOrNull() }
                            val ownerMembershipId = agent?.ownerUserId?.let { ownerIdentityId ->
                                runCatching {
                                    membershipRepositoryProvider?.ifAvailable
                                        ?.listActiveMembershipsByIdentity(ownerIdentityId)
                                        ?.firstOrNull { it.tenantId == tenantId }
                                        ?.id
                                }.getOrNull()
                            }
                            val isDelegated = actMap != null
                            // 委托态下发起方是 Agent（SA membershipId），被代表人是人类（可点击确认不触发自批死锁）；
                            // 自主态下发起方是 Agent，审批人路由至 Owner 对应租户 membershipId。
                            val saMembershipId = agent?.applicationId?.let { appId ->
                                runCatching { agentIdentityRepositoryProvider?.ifAvailable?.findServiceAccountMembershipIdByApplicationId(appId) }.getOrNull()
                            }
                            val reqMembershipId = if (isDelegated) {
                                saMembershipId ?: 0L
                            } else {
                                saMembershipId ?: humanMembershipId
                            }
                            val reqMembershipUuid = if (isDelegated) {
                                agent?.uuid ?: actMap?.get("sub")?.toString().orEmpty()
                            } else {
                                agent?.uuid ?: humanMembershipUuid
                            }
                            val approval = if (approvalSvc != null && (humanMembershipId > 0L || reqMembershipId > 0L)) {
                                approvalSvc.createOrReusePending(
                                    tenantId = tenantId,
                                    agentId = agent?.id,
                                    agentUuid = agent?.uuid ?: agentUuid,
                                    requesterMembershipId = reqMembershipId,
                                    requesterMembershipUuid = reqMembershipUuid,
                                    onBehalfOfMembershipId = if (isDelegated && humanMembershipId > 0L) humanMembershipId else null,
                                    onBehalfOfMembershipUuid = if (isDelegated && humanMembershipId > 0L) humanMembershipUuid else null,
                                    expectedApproverMembershipId = ownerMembershipId,
                                    toolName = toolName,
                                    providerCode = null,
                                    actionArgs = actionArgs,
                                    reason = pdpDecision.reason
                                )
                            } else null
                            val merged = buildMap<String, Any?> {
                                putAll(extraData)
                                if (approval != null) {
                                    put("approval_id", approval.uuid)
                                    put("approval_url", "/approvals/${approval.uuid}")
                                }
                            }
                            deny(
                                decisionId, 403, pdpDecision.reasonCode ?: "APPROVAL_REQUIRED", toolName,
                                remediation = RemediationTypeEnum.APPROVAL_REQUIRED.name,
                                remediationData = merged
                            ) to indicator
                        }
                    }
                    RemediationTypeEnum.CONSENT_REQUIRED -> deny(
                        decisionId, 403, pdpDecision.reasonCode ?: "CONSENT_REQUIRED", toolName,
                        remediation = RemediationTypeEnum.CONSENT_REQUIRED.name,
                        remediationData = extraData
                    ) to indicator
                    RemediationTypeEnum.DENY -> deny(
                        decisionId, 403, pdpDecision.reasonCode ?: "PERMISSION_DENIED", toolName,
                        remediation = RemediationTypeEnum.DENY.name,
                        remediationData = extraData
                    ) to indicator
                }
            }
            mcpAccessGuard.checkActionBoundary(jwt, toolName)?.let {
                return deny(decisionId, 403, it, toolName) to indicator
            }
            return when (toolAuthz) {
                is ToolAuthorization.Allowed -> allow(decisionId, jwt, tenantId, toolName) to indicator
                is ToolAuthorization.Denied -> deny(decisionId, 403, toolAuthz.reason, toolName) to indicator
            }
        }
        return allow(decisionId, jwt, RequestContext.getTenantId(), null) to indicator
    }

    private fun evaluateWithUnifiedPdp(
        pdp: IPolicyDecisionService,
        jwt: Jwt,
        tenantId: Long,
        toolName: String,
        actionCode: String,
        actionArgs: Map<String, Any?>,
        authorities: Collection<String>,
        bizRef: String? = null
    ): AuthorizationDecision {
        val membershipId = jwt.claims["membership_id"]?.toString()?.toLongOrNull()
            ?: jwt.claims["user_id"]?.toString()?.toLongOrNull()
            ?: 0L
        val spaceId = runCatching { RequestContext.getSpaceId() }.getOrNull()
            ?: jwt.claims["space_id"]?.toString()?.toLongOrNull()
        val actMap = parseAct(jwt.claims["act"])
        val delegation = buildMap<String, Any?> {
            put("mode", jwt.claims["delegation_mode"]?.toString() ?: if (actMap != null) "delegated" else "autonomous")
            put("depth", actDepth(actMap))
            actMap?.get("sub")?.toString()?.let { put("actor_client_id", it) }
            if (actMap != null) jwt.subject?.let { put("on_behalf_of", it) }
        }
        val request = AuthorizationRequest(
            tenantId = tenantId,
            spaceId = spaceId,
            subject = SubjectDescriptor(
                userId = membershipId,
                attributes = mapOf("username" to (jwt.subject ?: ""))
            ),
            action = actionCode,
            resource = ResourceDescriptor(
                type = "mcp_tool",
                uuid = toolName,
                attributes = mapOf("tool_name" to toolName)
            ),
            environment = bizRef?.takeIf { it.isNotBlank() }?.let { mapOf("biz_ref" to it) } ?: emptyMap(),
            agent = mcpAccessGuard.buildAgentPdpContext(jwt, toolName),
            delegation = delegation,
            actionArgs = actionArgs,
            explicitAuthorities = authorities
        )
        return pdp.decide(request)
    }

    private fun actDepth(act: Map<*, *>?): Int {
        if (act == null) return 0
        val nested = act["act"] as? Map<*, *> ?: return 1
        return 1 + actDepth(nested)
    }

    /**
     * 从 body 解析 tools/call 的工具名与参数：仅当 body 可解析为 JSON-RPC 且
     * method == "tools/call" 且 params.name 非空才返回 (toolName, argsMap)。
     */
    @Suppress("UNCHECKED_CAST")
    private fun parseToolsCall(body: String?): Pair<String, Map<String, Any?>>? {
        if (body.isNullOrBlank()) return null
        val tree = runCatching { objectMapper.readTree(body) }.getOrNull() ?: return null
        if (tree.get("method")?.asString() != "tools/call") return null
        val params = tree.get("params") ?: return null
        val name = params.get("name")?.asString()?.takeIf { it.isNotBlank() } ?: return null
        val argsNode = params.get("arguments")
        val argsMap = if (argsNode != null && argsNode.isObject) {
            runCatching {
                objectMapper.convertValue(argsNode, object : TypeReference<Map<String, Any?>>() {})
            }.getOrDefault(emptyMap())
        } else {
            emptyMap()
        }
        return name to argsMap
    }

    /** allow：注入头齐全（UUID-only——tenant 头用 uuid，雪花 id 不出服务端边界）。 */
    private fun allow(
        decisionId: String,
        jwt: Jwt,
        tenantId: Long?,
        tool: String?,
        obligations: Map<String, Any?> = emptyMap()
    ): DecisionResult {
        val headers = buildMap {
            put(HEADER_DECISION_ID, decisionId)
            if (tenantId != null) tenantRefResolver.uuidOf(tenantId)?.let { put(HEADER_TENANT, it) }
            put(HEADER_SUBJECT, jwt.subject ?: "")
            put(HEADER_PRINCIPAL_TYPE, jwt.claims["principal_type"]?.toString() ?: "human")
            val act = parseAct(jwt.claims["act"])
            if (act != null) {
                (act["sub"]?.toString())?.let { put(HEADER_ACTOR, it) }
                if (decisionProperties.includeActChain) {
                    put(HEADER_ACT_CHAIN, objectMapper.writeValueAsString(act))
                }
            }
            val agentId = jwt.claims["agent_id"]?.toString() ?: act?.get("agent_id")?.toString()
            agentId?.takeIf { it.isNotBlank() }?.let { put(HEADER_AGENT_ID, it) }
            val autonomy = jwt.claims["autonomy_level"]?.toString() ?: act?.get("autonomy_level")?.toString()
            autonomy?.takeIf { it.isNotBlank() }?.let { put(HEADER_AUTONOMY_LEVEL, it) }
            val delegationMode = jwt.claims["delegation_mode"]?.toString()
                ?: if (act != null) "delegated" else null
            delegationMode?.takeIf { it.isNotBlank() }?.let { put(HEADER_DELEGATION_MODE, it) }
        }
        return DecisionResult(
            decisionId,
            allowed = true,
            httpStatus = 200,
            reason = null,
            tool = tool,
            injectHeaders = headers,
            obligations = obligations
        )
    }

    /**
     * 解析 JWT 的 act claim，统一归一为 RFC 8693 §4.3 的 object（Map）形态。
     *
     * 兼容两种形态：
     * - Map：本系统修复后签发的正确形态（签发侧 provider 塞 map、customizer 原样 emit）；
     * - String：修复前签发的历史令牌或外部签发方把 act 序列化成了 JSON 字符串——
     *   用 ObjectMapper 解析回 Map；解析失败（含非 JSON、非 object）按无 act 处理。
     *
     * x-uiam-actor / x-uiam-act-chain 注入与决策审计的 actor 解析都走本函数，
     * 保证读侧对 act 形态的语义一致（fail-closed：解析不出就没有 actor 头）。
     */
    internal fun parseAct(raw: Any?): Map<*, *>? = when (raw) {
        is Map<*, *> -> raw
        is String -> runCatching {
            objectMapper.readValue(raw, object : TypeReference<Map<String, Any?>>() {})
        }.getOrNull()
        else -> null
    }

    /** deny：只带 decision-id 头，状态码 + 原因码即决策语义。 */
    private fun deny(
        decisionId: String,
        status: Int,
        reason: String,
        tool: String?,
        remediation: String? = null,
        remediationData: Map<String, Any?> = emptyMap()
    ) =
        DecisionResult(
            decisionId,
            allowed = false,
            httpStatus = status,
            reason = reason,
            tool = tool,
            injectHeaders = mapOf(HEADER_DECISION_ID to decisionId),
            remediation = remediation,
            remediationData = remediationData
        )

    /** 结构化审计日志 + 异步写入 sys_logs（ADR-7：全量决策轨迹可查，异常不阻断热路径）。 */
    private fun audit(
        decisionId: String,
        input: DecisionInput,
        r: DecisionResult,
        indicator: String?,
        startedAt: Long
    ) {
        val tenantId = RequestContext.getTenantId()
        val jwt = (SecurityContextHolder.getContext().authentication as? JwtAuthenticationToken)?.token
        val actor = parseAct(jwt?.claims?.get("act"))?.get("sub")?.toString() ?: "-"
        val durationMs = (System.nanoTime() - startedAt) / 1_000_000
        auditLogger.info(
            "decision_id={} decision={} reason={} tenant_id={} subject={} actor={} tool={} resource={} indicator={} path={} method={} duration_ms={}",
            decisionId, if (r.allowed) "ALLOW" else "DENY", r.reason ?: "-",
            tenantId ?: -1L,
            jwt?.subject ?: "-",
            actor,
            r.tool ?: "-", input.resourceHeader ?: "-", indicator ?: "-",
            input.originalPath, input.originalMethod,
            durationMs
        )
        runCatching {
            val auditSvc = auditLogServiceProvider?.ifAvailable ?: return
            val subject = runCatching { auditSubjectResolverProvider?.ifAvailable?.resolve() }.getOrNull()
            auditSvc.saveAsync(
                AuditLogEntity(
                    tenantCode = runCatching { RequestContext.getTenantCode() }.getOrNull(),
                    auditType = AuditTypeEnum.ACCESS.code,
                    action = "GATEWAY_DECISION",
                    module = "gateway-decision",
                    description = "网关决策: ${if (r.allowed) "ALLOW" else "DENY"} (${r.tool ?: input.originalPath})",
                    userId = subject?.actorMembershipId,
                    username = subject?.actorName ?: jwt?.subject,
                    realName = subject?.actorName ?: jwt?.subject,
                    subjectType = subject?.subjectType,
                    onBehalfOfId = subject?.onBehalfOfId,
                    onBehalfOfName = subject?.onBehalfOfName,
                    actChain = subject?.actChainJson,
                    targetType = if (r.tool != null) "mcp_tool" else "gateway_route",
                    targetName = r.tool ?: input.originalPath,
                    requestUrl = input.originalPath,
                    requestMethod = input.originalMethod,
                    requestBody = decisionId,
                    result = if (r.allowed) AuditResultEnum.SUCCESS.code else AuditResultEnum.FAILURE.code,
                    errorMessage = r.reason,
                    duration = durationMs
                )
            )
        }.onFailure {
            auditLogger.debug("网关决策异步入库失败 decision_id={} err={}", decisionId, it.message)
        }
        runCatching {
            val agentUuid = jwt?.claims?.get("agent_id")?.toString()
            anomalyDetectorProvider?.ifAvailable?.recordDecisionOutcome(
                tenantId,
                agentUuid,
                r.remediation ?: if (r.allowed) "ALLOW" else "DENY",
                r.reason
            )
        }
    }
}
