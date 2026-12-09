package net.uiam.bridge.writeback

import org.slf4j.LoggerFactory
import org.springframework.scheduling.annotation.Scheduled
import org.springframework.stereotype.Component
import net.uiam.bridge.tunnel.BridgeTunnelMethods
import net.uiam.bridge.tunnel.BridgeTunnelRpc
import net.uiam.core.context.runWithTenantId
import net.uiam.core.domain.entity.IdentitySourceWritebackOutboxEntity
import net.uiam.core.repository.IdentitySourceRepository
import net.uiam.core.repository.IdentitySourceWritebackOutboxRepository
import net.uiam.core.service.security.SecretEncryptionService
import java.time.Duration
import java.time.OffsetDateTime
import java.util.concurrent.CompletionException
import tools.jackson.databind.json.JsonMapper

/**
 * Stage-3 回写中继（legacy ERP sidecar bridge，Task 10）。
 *
 * `@Scheduled` 轮询（`uiam.bridge.writeback.poll-interval-ms`，默认 5000）取
 * `findDue(now, 50)`（按 id 稳定序），逐条投递：
 *
 * 1. 源不在线（`isOnline == false`）或已禁用/删除 → 事件**暂缓**（`deferDue`，
 *    `now + 30 s`，不消耗重试）——`findDue` 按 id 稳定序限量，留置到期行会占满窗口
 *    饿死其它源/租户；
 * 2. 行不可投递（tenant/source 引用缺失、源行已软删/缺 uuid）或载荷永久不可解密 →
 *    直接终态死信（固定文案，不含载荷与异常内容）；
 * 3. [IdentitySourceWritebackOutboxRepository.claimDue] 条件更新原子认领（sending +
 *    2 min 租约，多节点防重）；认领失败（0 行）= 其它节点已认领 → 跳过；
 * 4. `request(sourceUuid, sync.writeback, {event_uuid, seq_no, entity_type, operation,
 *    external_id?, payload}, 30 s)` 推送；`payload` 是 `{"enc": …}` 解包解密后的规范化载荷
 *    （解密时机 = 发送前一刻）；
 * 5. 结果交 [BridgeWritebackAckService.applyResult]：`applied=true` → delivered（含
 *    external_id 回填与绑定补建）；失败（adapter `applied != true`、在线检查后才不可达、
 *    adapter 业务错误）→ 退避重排 / 第 8 次失败死信——结果未知也算一次尝试，adapter 按
 *    `event_uuid` 幂等去重。
 *
 * 单事件失败不影响同批其余事件；调度方法本身永不抛出（多节点各自运行，认领协议防重）。
 *
 * @author UIAM Team
 * @since 1.0.0
 */
@Component
open class BridgeWritebackRelayer(
    private val outboxRepository: IdentitySourceWritebackOutboxRepository,
    private val sourceRepository: IdentitySourceRepository,
    private val tunnelRpc: BridgeTunnelRpc,
    private val secretEncryptionService: SecretEncryptionService,
    private val ackService: BridgeWritebackAckService,
) {

    private val logger = LoggerFactory.getLogger(BridgeWritebackRelayer::class.java)

    @Scheduled(fixedDelayString = "\${uiam.bridge.writeback.poll-interval-ms:5000}")
    open fun relayDueEvents() {
        runCatching { relayBatch() }
            .onFailure { logger.warn("writeback relay cycle failed: {}", it.message) }
    }

    // ========== private ==========

    private fun relayBatch() {
        val due = outboxRepository.findDue(OffsetDateTime.now(), BATCH_SIZE) ?: return
        due.forEach { event ->
            runCatching { relayOne(event) }
                .onFailure { logger.warn("writeback relay failed: event={}, entityType={}, err={}", event.uuid, event.entityType, it.message) }
        }
    }

    private fun relayOne(event: IdentitySourceWritebackOutboxEntity) {
        val eventId = event.id ?: return
        val tenantId = event.tenantId
        val sourceId = event.sourceId
        // 引用缺失（tenant_id / source_id 为空）：行不可定位/不可投递 → 终态死信（固定文案）
        if (tenantId == null || sourceId == null) {
            outboxRepository.markDeadLetter(eventId, UNDELIVERABLE_MISSING_REFS)
            return
        }
        val source = sourceRepository.findById(sourceId)
        // 源行已不存在（软删过滤内查不到）或源缺 uuid：不可投递 → 终态死信（固定文案）
        val sourceUuid = source?.uuid
        if (source == null || sourceUuid == null) {
            runWithTenantId(tenantId) { outboxRepository.markDeadLetter(eventId, UNDELIVERABLE_SOURCE_GONE) }
            return
        }
        // 离线/禁用预检：暂缓（deferDue，+30 s）而非留置到期——不认领、不消耗重试，
        // 让出 findDue（按 id 稳定序限量）窗口，避免单源事件饿死其它源/租户；
        // 在线检查后才失败仍算一次尝试（见 push）
        if (!source.isEnabled() || !tunnelRpc.isOnline(sourceUuid)) {
            runWithTenantId(tenantId) {
                outboxRepository.deferDue(eventId, OffsetDateTime.now().plus(DEFER_INTERVAL))
            }
            return
        }
        // 原子认领（pending/租约过期 sending → sending + 租约）；0 行 = 其它节点已认领
        val claimed = runWithTenantId(tenantId) {
            outboxRepository.claimDue(eventId, OffsetDateTime.now().plus(CLAIM_LEASE))
        }
        if (claimed == 0) return
        runWithTenantId(tenantId) { push(event, sourceUuid) }
    }

    private fun push(event: IdentitySourceWritebackOutboxEntity, sourceUuid: String) {
        val eventId = event.id ?: return
        val eventUuid = event.uuid ?: return
        val tenantId = event.tenantId ?: return
        val payload = decryptPayload(eventUuid, event.payloadJson)
        if (payload == null) {
            // 永久性载荷失败（主密钥丢失/轮换未重加密、文档损坏）：一次性死信——
            // 留置 sending 只会每轮租约到期重认领、永不收敛且再度占满 findDue 窗口
            runWithTenantId(tenantId) { outboxRepository.markDeadLetter(eventId, PAYLOAD_UNDECRYPTABLE) }
            return
        }
        val tunnelPayload = buildMap<String, Any?> {
            put(KEY_EVENT_UUID, eventUuid)
            put(KEY_SEQ_NO, event.id)
            put(KEY_ENTITY_TYPE, event.entityType?.code)
            put(KEY_OPERATION, event.operation?.code)
            event.externalId?.let { put(KEY_EXTERNAL_ID, it) }
            put(KEY_PAYLOAD, payload)
        }
        val answer = try {
            tunnelRpc.request(sourceUuid, BridgeTunnelMethods.SYNC_WRITEBACK, tunnelPayload, RPC_TIMEOUT).join()
        } catch (ex: CompletionException) {
            val cause = ex.cause ?: ex
            // 结果未知（超时/路由失败）或 adapter 业务错误 = 一次失败尝试；adapter 按 event_uuid 幂等
            ackService.applyResult(eventUuid, applied = false, externalId = null, error = cause.message)
            return
        }
        if (answer[KEY_APPLIED] == true) {
            ackService.applyResult(
                eventUuid,
                applied = true,
                externalId = (answer[KEY_EXTERNAL_ID] as? String)?.takeIf { it.isNotBlank() },
                error = null,
            )
        } else {
            ackService.applyResult(
                eventUuid,
                applied = false,
                externalId = null,
                error = (answer[KEY_ERROR_MESSAGE] as? String)?.takeIf { it.isNotBlank() },
            )
        }
    }

    /** 发送前一刻解密 `{"enc": …}` 包装；解密失败返回 null（调用方置终态死信——永久性失败不重试）。
     *  载荷本身是规范化（键排序）JSON，解析出的 map 已是稳定键序。 */
    private fun decryptPayload(eventUuid: String, payloadJson: String?): Map<String, Any?>? {
        if (payloadJson.isNullOrBlank()) return null
        return try {
            @Suppress("UNCHECKED_CAST")
            val wrapper = JSON_MAPPER.readValue(payloadJson, Map::class.java) as Map<String, Any?>
            val ciphertext = wrapper[ENC_KEY] as? String ?: return null
            val canonicalJson = secretEncryptionService.decrypt(ciphertext)
            @Suppress("UNCHECKED_CAST")
            JSON_MAPPER.readValue(canonicalJson, Map::class.java) as Map<String, Any?>
        } catch (ex: Exception) {
            // 日志只带 event uuid：异常消息（GCM/Jackson）可能携带数据片段
            logger.error("writeback payload decrypt failed, dead-lettering: event={}", eventUuid)
            null
        }
    }

    private companion object {
        val JSON_MAPPER: JsonMapper = JsonMapper.builder().findAndAddModules().build()

        /** 单轮投递上限（与 findDue limit 一致）。 */
        const val BATCH_SIZE = 50

        /** 认领租约（> 30 s RPC 超时；过期自愈）。 */
        val CLAIM_LEASE: Duration = Duration.ofMinutes(2)

        /** sync.writeback 等待应答上限。 */
        val RPC_TIMEOUT: Duration = Duration.ofSeconds(30)

        /** 源暂不可投递（离线/禁用）时的暂缓窗口。 */
        val DEFER_INTERVAL: Duration = Duration.ofSeconds(30)

        /** 不可投递（引用缺失/源已删）与永久载荷失败的死信固定文案：不含载荷、异常与来源细节。 */
        const val UNDELIVERABLE_MISSING_REFS = "回写事件引用缺失，不可投递"
        const val UNDELIVERABLE_SOURCE_GONE = "回写目标身份源已不存在"
        const val PAYLOAD_UNDECRYPTABLE = "payload undecryptable"

        const val ENC_KEY = "enc"
        const val KEY_EVENT_UUID = "event_uuid"
        const val KEY_SEQ_NO = "seq_no"
        const val KEY_ENTITY_TYPE = "entity_type"
        const val KEY_OPERATION = "operation"
        const val KEY_EXTERNAL_ID = "external_id"
        const val KEY_PAYLOAD = "payload"
        const val KEY_APPLIED = "applied"
        const val KEY_ERROR_MESSAGE = "error_message"
    }
}
