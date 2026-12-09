package net.uiam.agent.approval.service

import org.springframework.beans.factory.ObjectProvider
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import net.uiam.agent.approval.domain.AgentActionApprovalApproveResp
import net.uiam.agent.approval.domain.AgentActionApprovalResp
import net.uiam.agent.approval.repository.AgentActionApprovalRecord
import net.uiam.agent.approval.repository.AgentActionApprovalRepository
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.service.impl.WebhookServiceImpl
import tech.zhenbei.unilibs.common.util.json.JacksonUtils
import tech.zhenbei.unilibs.rest.pagination.PageResult
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset
import java.util.Base64

enum class MandateVerifyResult {
    VALID_CONSUMED,
    INVALID_OR_EXPIRED,
    ARGS_MISMATCH
}

/**
 * 动作级 HITL 审批与单次防篡改 Execution Mandate 服务（ADR-4）。
 *
 * - 审批通过后签发短效（默认 120s）一次性 `mandate_token`，强绑定 `tool_name + canonical_sha256(action_args)`；
 * - 严格遵守 SoD（职责分离）：禁止发起人自批；
 * - 消费时原子更新为 `CONSUMED`，参数哈希不匹配直接拒绝防 Prompt Injection 劫持审批。
 */
@Service
open class AgentActionApprovalService(
    private val repository: AgentActionApprovalRepository,
    private val webhookServiceProvider: ObjectProvider<WebhookServiceImpl>? = null,
    private val mandateExchangeCodeStoreProvider: ObjectProvider<MandateExchangeCodeStore>? = null
) {
    private val secureRandom = SecureRandom()

    companion object {
        const val DEFAULT_APPROVAL_TTL_MINUTES = 15L
        const val DEFAULT_MANDATE_TTL_SECONDS = 120L

        /** 审批路由 wire 值：部门负责人（Task 9，委托请求优先路由代表成员的部门 leader）。 */
        const val ROUTING_DEPARTMENT_LEADER = "DEPARTMENT_LEADER"
        private val SENSITIVE_KEY_PATTERN = Regex("(secret|token|password|api_?key|authorization|credential)", RegexOption.IGNORE_CASE)
    }

    /**
     * 创建或复用（同租户 + 请求者 + agent + 工具 + 参数哈希 + 委托主体内的）
     * PENDING 审批行，返回承载存储态（含 [AgentActionApprovalRecord.approverRouting]）
     * 的行记录——调用方的响应标签必须取自本返回值（Fix round 1），不得用本地新算值。
     * 既有行的 onBehalfOf / expectedApprover / routing 一律不改写（行的身份不许在
     * 审批人脚下漂移）。
     */
    open fun createOrReusePending(
        tenantId: Long,
        agentId: Long?,
        agentUuid: String?,
        requesterMembershipId: Long,
        requesterMembershipUuid: String,
        onBehalfOfMembershipId: Long?,
        onBehalfOfMembershipUuid: String?,
        expectedApproverMembershipId: Long?,
        toolName: String,
        providerCode: String?,
        actionArgs: Map<String, Any?>?,
        reason: String?,
        bizRef: String? = null,
        callId: String? = null,
        approverRouting: String? = null
    ): AgentActionApprovalRecord {
        val now = LocalDateTime.now(ZoneOffset.UTC)
        val argsHash = canonicalSha256(actionArgs)
        val existing = repository.findActivePending(
            tenantId = tenantId,
            requesterMembershipId = requesterMembershipId,
            agentId = agentId,
            toolName = toolName,
            actionArgsHash = argsHash,
            now = now,
            onBehalfOfMembershipId = onBehalfOfMembershipId
        )
        if (existing != null) {
            runCatching {
                mandateExchangeCodeStoreProvider?.ifAvailable?.saveCorrelation(tenantId, existing.uuid, bizRef, callId)
            }
            return existing
        }
        val created = repository.insert(
            AgentActionApprovalRecord(
                tenantId = tenantId,
                agentId = agentId,
                agentUuid = agentUuid,
                requesterMembershipId = requesterMembershipId,
                requesterMembershipUuid = requesterMembershipUuid,
                onBehalfOfMembershipId = onBehalfOfMembershipId,
                onBehalfOfMembershipUuid = onBehalfOfMembershipUuid,
                expectedApproverMembershipId = expectedApproverMembershipId,
                toolName = toolName,
                providerCode = providerCode,
                actionArgsHash = argsHash,
                actionArgsSummary = summarizeArgs(actionArgs),
                reason = reason?.take(500),
                status = "PENDING",
                approverRouting = approverRouting,
                expiresAt = OffsetDateTime.now(ZoneOffset.UTC).plusMinutes(DEFAULT_APPROVAL_TTL_MINUTES)
            )
        )
        runCatching {
            mandateExchangeCodeStoreProvider?.ifAvailable?.saveCorrelation(tenantId, created.uuid, bizRef, callId)
        }
        runCatching {
            webhookServiceProvider?.ifAvailable?.publishEvent(
                event = "agent.approval.requested",
                tenantId = tenantId,
                spaceId = 0L,
                payload = buildMap {
                    put("event", "agent.approval.requested")
                    put("approval_id", created.uuid)
                    put("agent_uuid", created.agentUuid)
                    put("tool_name", created.toolName)
                    put("provider_code", created.providerCode)
                    put("on_behalf_of_membership_uuid", created.onBehalfOfMembershipUuid)
                    put("reason", created.reason)
                    put("expires_at", created.expiresAt?.toString())
                    bizRef?.takeIf { it.isNotBlank() }?.let { put("biz_ref", it) }
                    callId?.takeIf { it.isNotBlank() }?.let { put("call_id", it) }
                }
            )
        }
        return created
    }

    @Transactional
    open fun approve(
        tenantId: Long,
        approverMembershipId: Long,
        approverMembershipUuid: String,
        approvalUuid: String,
        decisionNote: String?,
        enforceApproverMatch: Boolean = false
    ): AgentActionApprovalApproveResp {
        val row = repository.findByUuid(tenantId, approvalUuid)
            ?: throwError(ErrorCodeEnum.AGENT_APPROVAL_NOT_FOUND, "动作审批单不存在: $approvalUuid")
        throwError(
            should = row.status != "PENDING",
            errorCode = ErrorCodeEnum.AGENT_APPROVAL_STATE_INVALID,
            "动作审批单当前状态不可批准: ${row.status}"
        )
        val now = LocalDateTime.now(ZoneOffset.UTC)
        if (row.expiresAt != null && row.expiresAt.toLocalDateTime().isBefore(now)) {
            throwError(ErrorCodeEnum.AGENT_APPROVAL_STATE_INVALID, "动作审批单已过期")
        }
        // Task 9：DEPARTMENT_LEADER 路由行的强校验只看落库的 approver_routing
        // （与 enforceApproverMatch 无关）——受托成员本人禁止自批（SoD），
        // 其余批准者仅限创建时指定的部门 leader；routing 为空的行维持旧行为。
        if (row.approverRouting == ROUTING_DEPARTMENT_LEADER) {
            throwError(
                should = row.onBehalfOfMembershipId != null && row.onBehalfOfMembershipId == approverMembershipId,
                errorCode = ErrorCodeEnum.AGENT_APPROVAL_SELF_FORBIDDEN,
                "禁止审批本人发起的动作请求"
            )
            throwError(
                should = row.expectedApproverMembershipId != approverMembershipId,
                errorCode = ErrorCodeEnum.ACCESS_DENIED,
                "无权审批该动作请求"
            )
        }
        if (enforceApproverMatch) {
            val isTarget = row.onBehalfOfMembershipId == approverMembershipId ||
                row.expectedApproverMembershipId == approverMembershipId
            throwError(
                should = !isTarget,
                errorCode = ErrorCodeEnum.ACCESS_DENIED,
                "无权审批该动作请求"
            )
        }
        throwError(
            should = row.requesterMembershipId > 0L && row.requesterMembershipId == approverMembershipId,
            errorCode = ErrorCodeEnum.AGENT_APPROVAL_SELF_FORBIDDEN,
            "禁止审批本人发起的动作请求"
        )

        val mandateToken = generateMandateToken()
        val mandateHash = sha256Hex(mandateToken)
        val mandateExpiresLocal = now.plusSeconds(DEFAULT_MANDATE_TTL_SECONDS)
        val updated = repository.approve(
            tenantId = tenantId,
            id = row.id,
            approverMembershipId = approverMembershipId,
            approverMembershipUuid = approverMembershipUuid,
            decisionNote = decisionNote?.trim()?.take(500),
            mandateTokenHash = mandateHash,
            mandateExpiresAt = mandateExpiresLocal,
            now = now
        )
        throwError(
            should = !updated,
            errorCode = ErrorCodeEnum.AGENT_APPROVAL_STATE_INVALID,
            "动作审批单已被并发处理"
        )
        val refreshed = repository.findByUuid(tenantId, approvalUuid) ?: row
        val refreshedResp = refreshed.toResp()
        val mandateExpiresOffset = mandateExpiresLocal.atOffset(ZoneOffset.UTC)
        // Batch 2B：审批通过推送 agent.approval.decided（只带 60s 单次 mandate_exchange_code，不传明文 mandate_token）
        runCatching {
            val codeStore = mandateExchangeCodeStoreProvider?.ifAvailable
            val corr = codeStore?.getCorrelation(tenantId, refreshedResp.id)
            val exchangeCode = codeStore?.issueExchangeCode(
                tenantId = tenantId,
                approvalId = refreshedResp.id,
                mandateToken = mandateToken,
                mandateExpiresAt = mandateExpiresOffset,
                toolName = refreshedResp.toolName,
                actionArgsHash = refreshedResp.actionArgsHash
            )
            webhookServiceProvider?.ifAvailable?.publishEvent(
                event = "agent.approval.decided",
                tenantId = tenantId,
                spaceId = 0L,
                payload = buildMap {
                    put("event", "agent.approval.decided")
                    put("approval_id", refreshedResp.id)
                    put("status", "APPROVED")
                    put("agent_uuid", refreshedResp.agentUuid)
                    put("tool_name", refreshedResp.toolName)
                    put("provider_code", refreshedResp.providerCode)
                    put("action_args_hash", refreshedResp.actionArgsHash)
                    put("approver_membership_uuid", approverMembershipUuid)
                    put("mandate_expires_at", mandateExpiresOffset.toString())
                    put("decided_at", refreshedResp.decidedAt?.toString() ?: OffsetDateTime.now(ZoneOffset.UTC).toString())
                    corr?.bizRef?.let { put("biz_ref", it) }
                    corr?.callId?.let { put("call_id", it) }
                    exchangeCode?.let { put("mandate_exchange_code", it) }
                }
            )
        }
        return AgentActionApprovalApproveResp(
            approval = refreshedResp,
            mandateToken = mandateToken,
            mandateExpiresAt = mandateExpiresOffset
        )
    }

    @Transactional
    open fun reject(
        tenantId: Long,
        approverMembershipId: Long,
        approverMembershipUuid: String,
        approvalUuid: String,
        decisionNote: String?,
        enforceApproverMatch: Boolean = false
    ): AgentActionApprovalResp {
        val row = repository.findByUuid(tenantId, approvalUuid)
            ?: throwError(ErrorCodeEnum.AGENT_APPROVAL_NOT_FOUND, "动作审批单不存在: $approvalUuid")
        throwError(
            should = row.status != "PENDING",
            errorCode = ErrorCodeEnum.AGENT_APPROVAL_STATE_INVALID,
            "动作审批单当前状态不可拒绝: ${row.status}"
        )
        if (enforceApproverMatch) {
            val isTarget = row.onBehalfOfMembershipId == approverMembershipId ||
                row.expectedApproverMembershipId == approverMembershipId
            throwError(
                should = !isTarget,
                errorCode = ErrorCodeEnum.ACCESS_DENIED,
                "无权审批该动作请求"
            )
        }
        throwError(
            should = row.requesterMembershipId > 0L && row.requesterMembershipId == approverMembershipId,
            errorCode = ErrorCodeEnum.AGENT_APPROVAL_SELF_FORBIDDEN,
            "禁止审批本人发起的动作请求"
        )
        val updated = repository.reject(
            tenantId = tenantId,
            id = row.id,
            approverMembershipId = approverMembershipId,
            approverMembershipUuid = approverMembershipUuid,
            decisionNote = decisionNote?.trim()?.take(500),
            now = LocalDateTime.now(ZoneOffset.UTC)
        )
        throwError(
            should = !updated,
            errorCode = ErrorCodeEnum.AGENT_APPROVAL_STATE_INVALID,
            "动作审批单已被并发处理"
        )
        val rejectedResp = (repository.findByUuid(tenantId, approvalUuid) ?: row).toResp()
        runCatching {
            val corr = mandateExchangeCodeStoreProvider?.ifAvailable?.getCorrelation(tenantId, rejectedResp.id)
            webhookServiceProvider?.ifAvailable?.publishEvent(
                event = "agent.approval.decided",
                tenantId = tenantId,
                spaceId = 0L,
                payload = buildMap {
                    put("event", "agent.approval.decided")
                    put("approval_id", rejectedResp.id)
                    put("status", "REJECTED")
                    put("agent_uuid", rejectedResp.agentUuid)
                    put("tool_name", rejectedResp.toolName)
                    put("provider_code", rejectedResp.providerCode)
                    put("approver_membership_uuid", approverMembershipUuid)
                    rejectedResp.decisionNote?.let { put("decision_note", it) }
                    put("decided_at", rejectedResp.decidedAt?.toString() ?: OffsetDateTime.now(ZoneOffset.UTC).toString())
                    corr?.bizRef?.let { put("biz_ref", it) }
                    corr?.callId?.let { put("call_id", it) }
                }
            )
        }
        return rejectedResp
    }

    open fun verifyAndConsumeMandate(
        tenantId: Long,
        mandateToken: String,
        toolName: String,
        actionArgs: Map<String, Any?>?
    ): MandateVerifyResult {
        val tokenHash = sha256Hex(mandateToken.trim())
        val row = repository.findByMandateHash(tenantId, tokenHash) ?: return MandateVerifyResult.INVALID_OR_EXPIRED
        val now = LocalDateTime.now(ZoneOffset.UTC)
        if (row.status != "APPROVED" || row.mandateExpiresAt == null || row.mandateExpiresAt.toLocalDateTime().isBefore(now)) {
            return MandateVerifyResult.INVALID_OR_EXPIRED
        }
        val expectedHash = canonicalSha256(actionArgs)
        if (row.toolName != toolName || row.actionArgsHash != expectedHash) {
            return MandateVerifyResult.ARGS_MISMATCH
        }
        val consumed = repository.consumeMandateAtomically(
            tenantId = tenantId,
            mandateTokenHash = tokenHash,
            toolName = toolName,
            actionArgsHash = expectedHash,
            now = now
        )
        return if (consumed) MandateVerifyResult.VALID_CONSUMED else MandateVerifyResult.INVALID_OR_EXPIRED
    }

    open fun getByUuid(tenantId: Long, uuid: String): AgentActionApprovalResp =
        (repository.findByUuid(tenantId, uuid)
            ?: throwError(ErrorCodeEnum.AGENT_APPROVAL_NOT_FOUND, "动作审批单不存在: $uuid")).toResp()

    open fun pageByTenant(tenantId: Long, status: String?, page: Long, size: Long): PageResult<AgentActionApprovalResp> {
        val res = repository.pageByTenant(tenantId, status, page, size)
        return PageResult.of(res.data.map { it.toResp() }, res.pagination.total, page, size)
    }

    open fun pageForApprover(
        tenantId: Long,
        membershipId: Long,
        status: String?,
        page: Long,
        size: Long
    ): PageResult<AgentActionApprovalResp> {
        val res = repository.pageForApprover(tenantId, membershipId, status, page, size)
        return PageResult.of(res.data.map { it.toResp() }, res.pagination.total, page, size)
    }

    fun canonicalSha256(args: Map<String, Any?>?): String {
        val normalized = normalizeValue(args ?: emptyMap<String, Any?>())
        val json = normalized?.let { JacksonUtils.convertJsonStr(it) } ?: "{}"
        return sha256Hex(json)
    }

    fun summarizeArgs(args: Map<String, Any?>?): String? {
        if (args.isNullOrEmpty()) return null
        val sanitized = sanitizeMap(args)
        val json = JacksonUtils.convertJsonStr(sanitized) ?: return null
        return if (json.length > 1000) json.substring(0, 997) + "..." else json
    }

    private fun sanitizeMap(input: Map<*, *>): Map<String, Any?> {
        val out = linkedMapOf<String, Any?>()
        for ((k, v) in input) {
            val key = k?.toString() ?: continue
            out[key] = when {
                SENSITIVE_KEY_PATTERN.containsMatchIn(key) -> "***"
                v is Map<*, *> -> sanitizeMap(v)
                else -> v
            }
        }
        return out
    }

    private fun normalizeValue(value: Any?): Any? = when (value) {
        null -> null
        is Map<*, *> -> value.entries
            .mapNotNull { (k, v) -> k?.toString()?.let { it to normalizeValue(v) } }
            .sortedBy { it.first }
            .associate { it.first to it.second }
        is Collection<*> -> value.map { normalizeValue(it) }
        is Number -> value.toString()
        else -> value
    }

    private fun generateMandateToken(): String {
        val bytes = ByteArray(24)
        secureRandom.nextBytes(bytes)
        return "mnd_" + Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
    }

    private fun sha256Hex(input: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(input.toByteArray(StandardCharsets.UTF_8))
        return digest.joinToString("") { "%02x".format(it) }
    }

    private fun AgentActionApprovalRecord.toResp(): AgentActionApprovalResp = AgentActionApprovalResp(
        id = uuid,
        internalId = id,
        agentUuid = agentUuid,
        requesterMembershipUuid = requesterMembershipUuid,
        onBehalfOfMembershipUuid = onBehalfOfMembershipUuid,
        toolName = toolName,
        providerCode = providerCode,
        actionArgsHash = actionArgsHash,
        actionArgsSummary = actionArgsSummary,
        reason = reason,
        status = status,
        approverMembershipUuid = approverMembershipUuid,
        decisionNote = decisionNote,
        mandateExpiresAt = mandateExpiresAt,
        decidedAt = decidedAt,
        consumedAt = consumedAt,
        expiresAt = expiresAt,
        createdAt = createdAt
    )
}
