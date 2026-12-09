package net.uiam.bridge.writeback

import org.springframework.stereotype.Service
import net.uiam.bridge.domain.enums.BridgeWritebackStatus
import net.uiam.bridge.domain.req.BridgeWritebackAckReq
import net.uiam.bridge.domain.resp.BridgeWritebackAckResp
import net.uiam.core.context.runWithTenantId
import net.uiam.core.domain.entity.IdentitySourceBindingEntity
import net.uiam.core.domain.entity.IdentitySourceEntity
import net.uiam.core.domain.entity.IdentitySourceWritebackOutboxEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.repository.IdentitySourceBindingRepository
import net.uiam.core.repository.IdentitySourceRepository
import net.uiam.core.repository.IdentitySourceWritebackOutboxRepository
import java.time.OffsetDateTime

/**
 * Stage-3 回写回执服务（legacy ERP sidecar bridge，Task 10）。
 *
 * 承接两条回执路径：
 * - 同步路径：Sidecar `POST /writeback-events/{eventUuid}/ack`（[ack]，守卫后调用）；
 * - 中继路径：[BridgeWritebackRelayer] 拿到隧道 RPC 结果后调 [applyResult]。
 *
 * 状态机（存储码 → wire 映射只在本类一处）：
 * - `applied = true` → sent（wire delivered）+ 回填返回的 external_id + 在
 *   `(source, entity_type, internal_id)` 无绑定时补建 `managed_by_source = false` 绑定；
 * - `applied = false` → 退避重排 pending：`now + min(2^retry_count+1, 60) × 10 s`；
 *   第 [MAX_ATTEMPTS] 次失败 → dead（wire dead_letter，人工介入）；
 * - 终态（sent / dead）幂等 no-op，回执原样回显 wire 状态；
 * - 他源事件 / 未知 uuid → resource_not_found（不泄露存在性）。
 *
 * 隧道 RPC 与 adapter 错误文案允许进 `last_error`（截断到 [ERROR_MAX_LENGTH] = 列宽
 * VARCHAR(500)）；载荷（明文/密文/adapter 视图）绝不入错误信息。
 *
 * @author UIAM Team
 * @since 1.0.0
 */
@Service
open class BridgeWritebackAckService(
    private val outboxRepository: IdentitySourceWritebackOutboxRepository,
    private val bindingRepository: IdentitySourceBindingRepository,
    private val sourceRepository: IdentitySourceRepository,
) {

    /**
     * Sidecar 同步回执入口：归属校验（他源 → 404）后应用回执，返回 wire 状态视图。
     */
    open fun ack(source: IdentitySourceEntity, eventUuid: String, req: BridgeWritebackAckReq): BridgeWritebackAckResp {
        val tenantId = source.tenantId ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "回写事件不存在: $eventUuid")
        return runWithTenantId(tenantId) {
            val event = outboxRepository.findByUuid(eventUuid)
                ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "回写事件不存在: $eventUuid")
            if (event.sourceId != source.id) {
                throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "回写事件不存在: $eventUuid")
            }
            applyResult(eventUuid, req.applied, req.externalId, req.errorMessage)
            val after = outboxRepository.findByUuid(eventUuid)
            BridgeWritebackAckResp(eventUuid = eventUuid, status = toWireStatus(after?.status))
        }
    }

    /**
     * 中继/回执共用结果应用：applied=true 置 delivered（含 external_id 回填与绑定补建）；
     * applied=false 退避重排或死信。终态幂等 no-op。事件不存在时静默返回（幂等）。
     */
    open fun applyResult(eventUuid: String, applied: Boolean, externalId: String?, error: String?) {
        val event = outboxRepository.findByUuid(eventUuid) ?: return
        val tenantId = event.tenantId ?: return
        val id = event.id ?: return
        runWithTenantId(tenantId) {
            // 终态（sent/dead）幂等：重复回执/双节点竞态不改写状态
            if (event.status == IdentitySourceWritebackOutboxRepository.STATUS_SENT ||
                event.status == IdentitySourceWritebackOutboxRepository.STATUS_DEAD
            ) {
                return@runWithTenantId
            }
            if (applied) {
                outboxRepository.markDelivered(id)
                if (!externalId.isNullOrBlank() && externalId != event.externalId) {
                    outboxRepository.updateExternalId(id, externalId)
                }
                backfillBinding(event, externalId)
            } else {
                scheduleRetryOrDeadLetter(id, event.retryCount, error)
            }
        }
    }

    // ========== private ==========

    /** 失败重排：新次数 = retry_count + 1；耗尽（≥ [MAX_ATTEMPTS]）→ dead；否则退避重排。 */
    private fun scheduleRetryOrDeadLetter(id: Long, retryCount: Int, error: String?) {
        val newCount = retryCount + 1
        val lastError = (error?.takeIf { it.isNotBlank() } ?: DEFAULT_FAILURE_MESSAGE).take(ERROR_MAX_LENGTH)
        if (newCount >= MAX_ATTEMPTS) {
            outboxRepository.markDeadLetter(id, lastError)
        } else {
            val backoffSeconds = minOf(1 shl newCount, BACKOFF_CAP_BASE) * BACKOFF_UNIT_SECONDS
            outboxRepository.markRetry(id, newCount, OffsetDateTime.now().plusSeconds(backoffSeconds.toLong()), lastError)
        }
    }

    /** 回执带回新 external_id 且该内部实体在本源下尚无绑定 → 补建 managed_by_source = false 绑定。 */
    private fun backfillBinding(event: IdentitySourceWritebackOutboxEntity, externalId: String?) {
        val sourceId = event.sourceId ?: return
        val entityType = event.entityType ?: return
        val internalId = event.internalId ?: return
        val newExternalId = externalId?.takeIf { it.isNotBlank() } ?: return
        val existing = bindingRepository.findByInternalIds(sourceId, entityType, listOf(internalId))[internalId]
        if (existing != null) return
        bindingRepository.insert(
            IdentitySourceBindingEntity(
                tenantId = event.tenantId,
                spaceId = sourceRepository.findById(sourceId)?.spaceId,
                sourceId = sourceId,
                entityType = entityType,
                externalId = newExternalId,
                internalId = internalId,
                managedBySource = false,
                lastSyncedAt = OffsetDateTime.now(),
            )
        )
    }

    /** stored → wire 映射（全工程唯一出口）：sent → delivered、dead → dead_letter、其余（pending/sending）→ pending。 */
    private fun toWireStatus(stored: String?): BridgeWritebackStatus = when (stored) {
        IdentitySourceWritebackOutboxRepository.STATUS_SENT -> BridgeWritebackStatus.DELIVERED
        IdentitySourceWritebackOutboxRepository.STATUS_DEAD -> BridgeWritebackStatus.DEAD_LETTER
        else -> BridgeWritebackStatus.PENDING
    }

    private companion object {
        /** 最大投递尝试次数（含首次；第 8 次失败进死信）。 */
        const val MAX_ATTEMPTS = 8

        /** 退避基数上限（2^n 封顶，n 为新重试计数）。 */
        const val BACKOFF_CAP_BASE = 60

        /** 退避单位（秒）：2^n × 10 s。 */
        const val BACKOFF_UNIT_SECONDS = 10

        /** last_error 列宽 VARCHAR(500)。 */
        const val ERROR_MAX_LENGTH = 500

        /** 回执未带失败原因时的兜底文案（不含载荷内容）。 */
        const val DEFAULT_FAILURE_MESSAGE = "adapter 回执 applied=false"
    }
}
