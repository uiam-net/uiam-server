package net.uiam.bridge.proxy

import org.slf4j.LoggerFactory
import org.springframework.beans.factory.ObjectProvider
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken
import org.springframework.stereotype.Service
import net.uiam.agent.decision.ProgrammaticDecisionContext
import net.uiam.agent.decision.ProgrammaticDecisionReq
import net.uiam.agent.decision.ProgrammaticDecisionResp
import net.uiam.agent.decision.ProgrammaticDecisionService
import net.uiam.agent.decision.ProgrammaticRemediation
import net.uiam.agent.decision.ProgrammaticToolDescriptor
import net.uiam.audit.domain.entity.AuditLogEntity
import net.uiam.audit.domain.enums.AuditActionEnum
import net.uiam.audit.domain.enums.AuditResultEnum
import net.uiam.audit.domain.enums.AuditTypeEnum
import net.uiam.audit.service.IAuditLogService
import net.uiam.bridge.domain.req.BridgeProxyInvokeReq
import net.uiam.bridge.domain.req.BridgeSubjectResolveReq
import net.uiam.bridge.domain.resp.BridgeProxyInvokeResp
import net.uiam.bridge.repository.BridgeSidecarApplicationRepository
import net.uiam.bridge.service.BridgeSubjectResolveService
import net.uiam.bridge.tunnel.BridgeTunnelMethods
import net.uiam.bridge.tunnel.BridgeTunnelRemoteException
import net.uiam.bridge.tunnel.BridgeTunnelRpc
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.IdentitySourceEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.repository.IdentitySourceRepository
import net.uiam.core.repository.MembershipRepository
import tech.zhenbei.unilibs.rest.problem.ProblemException
import tools.jackson.databind.PropertyNamingStrategies
import tools.jackson.databind.json.JsonMapper
import java.time.Duration
import java.util.UUID
import java.util.concurrent.CompletionException

/**
 * 云端代理调用服务（Task 11：server-side PEP over the tunnel）。
 *
 * 云端 Agent/工作台够不到 on-prem Sidecar 时改调 UIAM，本服务是服务端执行点
 * （`POST /v1/bridge/sources/{sourceUuid}/proxy-invoke`，调用方为租户主体自身，
 * **不是**该源的 Sidecar M2M 凭证）。fail-closed 管线——任何一步不通过都到不了 adapter：
 *
 * 1. 源存在（404 `identity_source_not_found`）→ JWT `tenant_id` == `source.tenantId`
 *    （403 `tenant_mismatch`）→ sidecar 凭证拒收（调用方 `client_id`/`azp` 等于该源绑定
 *    应用 → 403 `bridge_source_forbidden`）；
 * 2. actor binding（修复轮）——JWT 即执行者：body 显式命名的 `agent_uuid` /
 *    `subject_membership_uuid` 仅在与 JWT 自身一致、或调用方为注册 Broker 应用
 *    （[ProgrammaticDecisionService.isBrokerCaller]）时被采纳；否则在进入 PDP 之前
 *    HTTP 200 `{allowed=false, reason_code=agent_not_allowed|subject_not_allowed}`——
 *    PDP 永远不会为被点名的第三方 agent/主体评估本端点的执行请求；
 * 3. PDP —— [ProgrammaticDecisionService.decide]（请求线程上运行，PDP 自己读
 *    SecurityContext/RequestContext）；非 `ALLOW` → HTTP 200 `{allowed=false, reason_code,
 *    remediation}`，停在隧道之前；
 * 4. 主体 —— resolve-subject 换算 ERP 侧标识；`member_status=disabled` → 403
 *    `access_denied`；human 无 `external_user_id` → 404 `external_mapping_not_found`；
 * 5. 隧道 —— `erp.proxy_invoke`（30 s）携带 `{request_id, caller, operation, args, http,
 *    obligations}`；应答键原样拷入 `{allowed=true, status_code?, headers?, data?,
 *    body_base64?}`；离线/超时/路由失败 → 503 `identity_source_unreachable`；
 *    adapter 业务错 → HTTP 200 `{allowed=false, reason_code=erp_error,
 *    remediation={adapter_code, adapter_message}}`；
 * 6. 审计 —— 一条 `SECURITY` 记录（操作名/主体/agent/外部 id/outcome/时长）；
 *    `requestBody` 恒空，args/HTTP/应答数据不进任何审计字段与日志；审计失败不影响调用
 *    （只记失败异常类名）。
 *
 * 已知边界（spec 明示，不在此解决）：`operation`/`risk_level` 为调用方声明值，PDP 按
 * 声明值裁决；caller 空间与 `source.spaceId` 的绑定不在本端点校验（PDP 对调用方的
 * RBAC/ABAC 是闸门）。
 *
 * @author UIAM Team
 */
@Service
open class BridgeProxyInvokeService(
    private val identitySourceRepository: IdentitySourceRepository,
    private val sidecarApplicationRepository: BridgeSidecarApplicationRepository,
    private val membershipRepository: MembershipRepository,
    private val decisionService: ProgrammaticDecisionService,
    private val subjectResolveService: BridgeSubjectResolveService,
    private val tunnelRpc: BridgeTunnelRpc,
    private val auditLogServiceProvider: ObjectProvider<IAuditLogService>? = null,
) {

    private val logger = LoggerFactory.getLogger(BridgeProxyInvokeService::class.java)

    /** 隧道主体快照（审计与 caller 块共用） */
    private data class SubjectSnapshot(
        val membershipUuid: String,
        val username: String,
        val externalUserId: String?,
        val orgExternalIds: List<String>,
    )

    open fun invoke(sourceUuid: String, req: BridgeProxyInvokeReq, mandateTokenHeader: String?): BridgeProxyInvokeResp {
        // ===== 1. 门禁（任何失败都不触达 PDP/隧道）=====
        val source = identitySourceRepository.findByUuid(sourceUuid)
            ?: throwError(ErrorCodeEnum.IDENTITY_SOURCE_NOT_FOUND, "身份源不存在: $sourceUuid")
        val jwt = currentJwt()
        // claim 形状与 BridgeSourceGuard 同口径（String 或 Number）
        val claimedTenantId = jwt.claimAsText(CLAIM_TENANT_ID)
        throwError(
            should = claimedTenantId.isNullOrBlank() || source.tenantId == null || claimedTenantId != source.tenantId.toString(),
            errorCode = ErrorCodeEnum.TENANT_MISMATCH,
            "token 租户与身份源不匹配",
        )
        // sidecar 自有凭证不得作为调用方（比较口径复用守卫：client_id，azp 回落）
        val claimedClientId = jwt.claimAsText(CLAIM_CLIENT_ID) ?: jwt.claimAsText(CLAIM_AZP)
        val sidecarApplicationId = source.sidecarApplicationId
        if (claimedClientId != null && sidecarApplicationId != null) {
            val boundClientId = sidecarApplicationRepository.findClientIdById(sidecarApplicationId)
            if (!boundClientId.isNullOrBlank() && boundClientId == claimedClientId) {
                throwError(ErrorCodeEnum.BRIDGE_SOURCE_FORBIDDEN, "Sidecar 凭证不得调用代理端点")
            }
        }

        // ===== 2-4. 管线（actor binding → PDP → 主体 → 隧道），出口处审计一次 =====
        val startedAt = System.currentTimeMillis()
        val operation = req.operation.trim()
        val explicitAgentUuid = req.agentUuid?.trim()?.takeIf { it.isNotEmpty() }
        val jwtAgentId = jwt.claimAsText(CLAIM_AGENT_ID)?.takeIf { it.isNotBlank() }
        val explicitSubjectUuid = req.subjectMembershipUuid?.trim()?.takeIf { it.isNotEmpty() }
        val callerSubjectUuid = resolveCallerMembershipUuid(jwt)

        var outcome = OUTCOME_POLICY_DENIED
        var reasonCode: String? = null
        var subject: SubjectSnapshot? = null
        var decision: ProgrammaticDecisionResp? = null
        val delegationMode = jwt.claimAsText(CLAIM_DELEGATION_MODE)
        try {
            // Actor binding（修复轮）：JWT 即执行者。body 显式命名的 agent/主体仅在
            // 与 JWT 自身一致、或调用方为注册 Broker 应用时被采纳；否则在进入 PDP
            // 之前拒绝（HTTP 200 denied 信封，审计 denied outcome）——PDP 永远不会
            // 为被点名的第三方 agent/主体评估本端点的执行请求。
            if (explicitAgentUuid != null || explicitSubjectUuid != null) {
                val brokerCaller = decisionService.isBrokerCaller(jwt)
                if (!brokerCaller) {
                    if (explicitAgentUuid != null && explicitAgentUuid != jwtAgentId) {
                        reasonCode = REASON_AGENT_NOT_ALLOWED
                        return BridgeProxyInvokeResp(allowed = false, reasonCode = REASON_AGENT_NOT_ALLOWED)
                    }
                    if (explicitSubjectUuid != null && explicitSubjectUuid != callerSubjectUuid) {
                        reasonCode = REASON_SUBJECT_NOT_ALLOWED
                        return BridgeProxyInvokeResp(allowed = false, reasonCode = REASON_SUBJECT_NOT_ALLOWED)
                    }
                }
            }
            val agentUuid = explicitAgentUuid ?: jwtAgentId
            decision = decisionService.decide(buildDecisionReq(req, explicitSubjectUuid, agentUuid, jwt, mandateTokenHeader))
            if (decision.decision != DECISION_ALLOW) {
                reasonCode = decision.reasonCode
                return deniedResp(decision, reasonCode)
            }

            // 被代理主体：显式声明优先（PDP 主体绑定守卫已裁决），否则调用方自身
            val membershipUuid = explicitSubjectUuid
                ?: callerSubjectUuid
                ?: throwError(ErrorCodeEnum.ACCESS_DENIED, "无法识别调用方主体")
            outcome = OUTCOME_SUBJECT_REJECTED
            val resolveResp = try {
                subjectResolveService.resolve(source, BridgeSubjectResolveReq(membershipUuid, agentUuid))
            } catch (ex: ProblemException) {
                reasonCode = ex.code
                throw ex
            }
            if (resolveResp.memberStatus == MEMBER_STATUS_DISABLED) {
                reasonCode = ErrorCodeEnum.ACCESS_DENIED.problemCode
                throwError(ErrorCodeEnum.ACCESS_DENIED, "成员已停用")
            }
            if (resolveResp.accountType == ACCOUNT_TYPE_HUMAN && resolveResp.externalUserId.isNullOrBlank()) {
                reasonCode = ErrorCodeEnum.EXTERNAL_MAPPING_NOT_FOUND.problemCode
                throwError(ErrorCodeEnum.EXTERNAL_MAPPING_NOT_FOUND, "成员未绑定 ERP 外部标识: $membershipUuid")
            }
            subject = SubjectSnapshot(
                membershipUuid = membershipUuid,
                username = resolveResp.username,
                externalUserId = resolveResp.externalUserId,
                orgExternalIds = resolveResp.orgExternalIds,
            )

            val answer = try {
                tunnelRpc.request(
                    source.uuid ?: sourceUuid,
                    BridgeTunnelMethods.ERP_PROXY_INVOKE,
                    buildTunnelPayload(req, operation, agentUuid, delegationMode, decision, subject),
                    RPC_TIMEOUT,
                ).join()
            } catch (ex: CompletionException) {
                val cause = ex.cause ?: ex
                if (cause is BridgeTunnelRemoteException) {
                    // adapter 应答 ok:false（ALLOW 之后的业务错）→ 200 erp_error 信封
                    outcome = OUTCOME_ERP_ERROR
                    reasonCode = REASON_ERP_ERROR
                    return BridgeProxyInvokeResp(
                        allowed = false,
                        decisionId = decision.decisionId,
                        reasonCode = REASON_ERP_ERROR,
                        remediation = mapOf(
                            "adapter_code" to cause.code,
                            "adapter_message" to cause.message,
                        ),
                    )
                }
                if (cause is ProblemException) {
                    outcome = OUTCOME_UNREACHABLE
                    reasonCode = cause.code
                    throw cause
                }
                throw cause
            }
            outcome = OUTCOME_ALLOWED
            return allowedResp(decision, answer)
        } finally {
            audit(source, operation, explicitAgentUuid ?: jwtAgentId, subject ?: callerSubjectUuid?.let {
                SubjectSnapshot(membershipUuid = it, username = "", externalUserId = null, orgExternalIds = emptyList())
            }, outcome, reasonCode, System.currentTimeMillis() - startedAt)
        }
    }

    // ================================ private ================================

    private fun currentJwt(): Jwt? =
        (SecurityContextHolder.getContext().authentication as? JwtAuthenticationToken)?.token

    private fun Jwt?.claimAsText(name: String): String? {
        val raw = this?.claims?.get(name) ?: return null
        return when (raw) {
            is String -> raw
            is Number -> raw.toString()
            else -> raw.toString()
        }
    }

    /**
     * 调用方自身 membership uuid（与 PDP JWT 分支同口径）：
     * `membership_uuid` claim → `membership_id` / `user_id` claim 换算
     * （[MembershipRepository.findMembershipUuidById]，租户谓词随请求上下文）。
     */
    private fun resolveCallerMembershipUuid(jwt: Jwt?): String? {
        val claimUuid = jwt.claimAsText(CLAIM_MEMBERSHIP_UUID)?.takeIf { it.isNotBlank() }
        if (claimUuid != null) return claimUuid
        val memberId = jwt.claimAsText(CLAIM_MEMBERSHIP_ID)?.toLongOrNull()
            ?: jwt.claimAsText(CLAIM_USER_ID)?.toLongOrNull()
            ?: return null
        return runCatching { membershipRepository.findMembershipUuidById(memberId) }.getOrNull()
    }

    private fun buildDecisionReq(
        req: BridgeProxyInvokeReq,
        explicitSubjectUuid: String?,
        agentUuid: String?,
        jwt: Jwt?,
        mandateTokenHeader: String?,
    ): ProgrammaticDecisionReq = ProgrammaticDecisionReq(
        agentUuid = agentUuid,
        subjectMembershipUuid = explicitSubjectUuid,
        action = PDP_ACTION_EXECUTE,
        tool = ProgrammaticToolDescriptor(
            name = req.operation.trim(),
            category = PDP_TOOL_CATEGORY,
            riskLevel = req.riskLevel,
        ),
        actionArgs = req.args,
        context = ProgrammaticDecisionContext(
            delegationMode = jwt.claimAsText(CLAIM_DELEGATION_MODE),
            callerClientId = jwt.claimAsText(CLAIM_CALLER_CLIENT_ID)
                ?: jwt.claimAsText(CLAIM_CLIENT_ID)
                ?: jwt.claimAsText(CLAIM_AZP),
        ),
        mandateToken = req.mandateToken?.trim()?.takeIf { it.isNotEmpty() }
            ?: mandateTokenHeader?.trim()?.takeIf { it.isNotEmpty() },
    )

    /** PDP 非 ALLOW 的 HTTP 200 denied 信封（remediation 机器可读透传） */
    private fun deniedResp(decision: ProgrammaticDecisionResp, reasonCode: String?): BridgeProxyInvokeResp =
        BridgeProxyInvokeResp(
            allowed = false,
            decisionId = decision.decisionId,
            reasonCode = reasonCode,
            remediation = remediationMap(decision.remediation),
        )

    /** adapter 应答键原样拷贝（缺键保持 null） */
    private fun allowedResp(decision: ProgrammaticDecisionResp, answer: Map<String, Any?>): BridgeProxyInvokeResp =
        BridgeProxyInvokeResp(
            allowed = true,
            decisionId = decision.decisionId,
            statusCode = (answer[KEY_STATUS_CODE] as? Number)?.toInt(),
            headers = (answer[KEY_HEADERS] as? Map<*, *>)
                ?.entries?.associate { it.key.toString() to (it.value?.toString() ?: "") }
                ?.takeIf { it.isNotEmpty() },
            data = answer[KEY_DATA],
            bodyBase64 = answer[KEY_BODY_BASE64] as? String,
        )

    /** erp.proxy_invoke 载荷（args/HTTP 体严禁入日志；载荷只经隧道帧出网） */
    private fun buildTunnelPayload(
        req: BridgeProxyInvokeReq,
        operation: String,
        agentUuid: String?,
        delegationMode: String?,
        decision: ProgrammaticDecisionResp,
        subject: SubjectSnapshot,
    ): Map<String, Any?> = buildMap {
        put(KEY_REQUEST_ID, UUID.randomUUID().toString())
        put(KEY_CALLER, buildMap<String, Any?> {
            put("membership_uuid", subject.membershipUuid)
            put("username", subject.username)
            subject.externalUserId?.let { put("external_user_id", it) }
            put("org_external_ids", subject.orgExternalIds)
            agentUuid?.let { put("agent_uuid", it) }
            delegationMode?.let { put("delegation_mode", it) }
            decision.effectiveAutonomyLevel?.let { put("autonomy_level", it) }
        })
        put(KEY_OPERATION, operation)
        put(KEY_ARGS, req.args ?: emptyMap<String, Any?>())
        put(KEY_HTTP, buildMap<String, Any?> {
            req.http?.let { http ->
                put("method", http.method?.trim())
                put("path", http.path?.trim())
                http.query?.let { put("query", it) }
                http.headers?.let { put("headers", sanitizeHeaders(it)) }
                http.bodyBase64?.let { put("body_base64", it) }
            }
        })
        decision.obligations?.let { put(KEY_OBLIGATIONS, it) }
    }

    /** 保留头剔除（大小写不敏感）：authorization / proxy-authorization / host / cookie / x-uiam-* */
    private fun sanitizeHeaders(headers: Map<String, String>): Map<String, String> =
        headers.filterKeys { key ->
            val lowered = key.lowercase()
            lowered !in RESERVED_HEADERS && !lowered.startsWith(RESERVED_HEADER_PREFIX)
        }

    /** ProgrammaticRemediation → snake_case map（与 PDP HTTP wire 同形） */
    private fun remediationMap(remediation: ProgrammaticRemediation?): Map<String, Any?>? =
        remediation?.let {
            @Suppress("UNCHECKED_CAST")
            SNAKE_MAPPER.convertValue(it, Map::class.java) as Map<String, Any?>
        }

    /**
     * 一条 SECURITY 审计：操作名 / 主体 / agent / 外部 id / outcome / 时长。
     * requestBody 恒空；args/HTTP/应答数据不进任何字段；审计失败只记异常类名，绝不影响调用。
     */
    private fun audit(
        source: IdentitySourceEntity,
        operation: String,
        agentUuid: String?,
        subject: SubjectSnapshot?,
        outcome: String,
        reasonCode: String?,
        durationMs: Long,
    ) {
        runCatching {
            val auditService = auditLogServiceProvider?.ifAvailable ?: return@runCatching
            val remark = listOfNotNull(
                agentUuid?.let { "agent_uuid=$it" },
                subject?.externalUserId?.let { "external_user_id=$it" },
            ).joinToString("; ")
            auditService.saveAsync(
                AuditLogEntity(
                    tenantCode = runCatching { RequestContext.getTenantCode() }.getOrNull(),
                    auditType = AuditTypeEnum.SECURITY.code,
                    action = AUDIT_ACTION,
                    module = AUDIT_MODULE,
                    description = "ERP 代理调用: outcome=$outcome" + (reasonCode?.let { " ($it)" } ?: ""),
                    username = subject?.membershipUuid,
                    targetType = AUDIT_TARGET_TYPE,
                    targetId = source.id,
                    targetName = operation,
                    requestUrl = "/v1/bridge/sources/${source.uuid}/proxy-invoke",
                    requestMethod = "POST",
                    requestBody = null,
                    result = if (outcome == OUTCOME_ALLOWED) AuditResultEnum.SUCCESS.code else AuditResultEnum.FAILURE.code,
                    errorMessage = reasonCode,
                    duration = durationMs,
                    remark = remark.ifBlank { null },
                ),
            )
        }.onFailure {
            logger.warn("bridge proxy invoke audit failed: source={} err={}", source.uuid, it.javaClass.simpleName)
        }
    }

    private companion object {
        val SNAKE_MAPPER: JsonMapper = JsonMapper.builder()
            .propertyNamingStrategy(PropertyNamingStrategies.SNAKE_CASE)
            .findAndAddModules()
            .build()

        /** erp.proxy_invoke 等待应答上限（与 sync.writeback 同 30 s） */
        val RPC_TIMEOUT: Duration = Duration.ofSeconds(30)

        const val DECISION_ALLOW = "ALLOW"
        const val PDP_ACTION_EXECUTE = "execute"
        const val PDP_TOOL_CATEGORY = "erp_sidecar"
        const val REASON_ERP_ERROR = "erp_error"
        const val REASON_AGENT_NOT_ALLOWED = "agent_not_allowed"
        const val REASON_SUBJECT_NOT_ALLOWED = "subject_not_allowed"

        /**
         * 审计动作落枚举 code（非 wire 小写形式）：AuditLogRsqlFilterAdapter 把 RSQL raw
         * 解析为枚举成员后与列值等值比较——写字符串字面量曾让该行无法被
         * `filter=action==ERP_PROXY_INVOKE` 查到（Task 12 run 4 实证，复审修正）。
         */
        val AUDIT_ACTION = AuditActionEnum.ERP_PROXY_INVOKE.code
        const val AUDIT_MODULE = "bridge-proxy"
        const val AUDIT_TARGET_TYPE = "erp_sidecar_source"

        const val OUTCOME_ALLOWED = "allowed"
        const val OUTCOME_POLICY_DENIED = "policy_denied"
        const val OUTCOME_SUBJECT_REJECTED = "subject_rejected"
        const val OUTCOME_ERP_ERROR = "erp_error"
        const val OUTCOME_UNREACHABLE = "unreachable"

        const val MEMBER_STATUS_DISABLED = "disabled"
        const val ACCOUNT_TYPE_HUMAN = "human"

        const val CLAIM_TENANT_ID = "tenant_id"
        const val CLAIM_CLIENT_ID = "client_id"
        const val CLAIM_AZP = "azp"
        const val CLAIM_AGENT_ID = "agent_id"
        const val CLAIM_MEMBERSHIP_UUID = "membership_uuid"
        const val CLAIM_MEMBERSHIP_ID = "membership_id"
        const val CLAIM_USER_ID = "user_id"
        const val CLAIM_CALLER_CLIENT_ID = "caller_client_id"
        const val CLAIM_DELEGATION_MODE = "delegation_mode"

        const val KEY_REQUEST_ID = "request_id"
        const val KEY_CALLER = "caller"
        const val KEY_OPERATION = "operation"
        const val KEY_ARGS = "args"
        const val KEY_HTTP = "http"
        const val KEY_OBLIGATIONS = "obligations"
        const val KEY_STATUS_CODE = "status_code"
        const val KEY_HEADERS = "headers"
        const val KEY_DATA = "data"
        const val KEY_BODY_BASE64 = "body_base64"

        val RESERVED_HEADERS = setOf("authorization", "proxy-authorization", "host", "cookie")
        const val RESERVED_HEADER_PREFIX = "x-uiam-"
    }
}
