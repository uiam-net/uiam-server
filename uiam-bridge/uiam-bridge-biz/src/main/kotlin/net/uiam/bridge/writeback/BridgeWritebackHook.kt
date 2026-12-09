package net.uiam.bridge.writeback

import org.slf4j.LoggerFactory
import org.springframework.stereotype.Component
import net.uiam.core.bridge.BridgeEntityChanged
import net.uiam.core.bridge.BridgeSyncContext
import net.uiam.core.bridge.IBridgeWritebackHook
import net.uiam.core.context.runWithTenantId
import net.uiam.core.domain.entity.IdentitySourceEntity
import net.uiam.core.domain.entity.IdentitySourceWritebackOutboxEntity
import net.uiam.core.domain.enums.bridge.BridgeEntityType
import net.uiam.core.repository.IdentitySourceBindingRepository
import net.uiam.core.repository.IdentitySourceRepository
import net.uiam.core.repository.IdentitySourceWritebackOutboxRepository
import net.uiam.core.service.security.SecretEncryptionService
import java.time.OffsetDateTime
import java.util.TreeMap
import tools.jackson.databind.json.JsonMapper

/**
 * Stage-3 回写发件箱捕获钩子（legacy ERP sidecar bridge，Task 10）。
 *
 * UIAM 拥有主权（uiam_master 或 hybrid 下已 claim）的实体发生变更时，在同一业务事务内
 * 把事件入队 identity_source_writeback_outbox（pending），由 [BridgeWritebackRelayer]
 * 经 Sidecar 反向隧道幂等回写老 ERP。
 *
 * 规则：
 * - 同步管线（[BridgeSyncContext] 有标记）内 no-op——事件来自源端，回写即回声；
 * - 目标 = `listWritebackTargets(tenantId)`（启用 + writeback_enabled + 非 erp_master）；
 * - USER / ORG：绑定仍 `managed_by_source = true` 的目标跳过（实体仍是源端主权）；
 *   ROLE_ASSIGNMENT：以 `subjectMembershipId` 的 USER 托管位为跳过锚点（新分配行尚无
 *   行级绑定，成员仍被源托管即视为源端语义）；
 * - `payload_json` = 规范化（键排序）JSON 经 `SecretEncryptionService` 加密后以
 *   `{"enc": "<enc:v1 密文>"}` 包装落库——JSON/JSONB 列必须存合法 JSON 文档，且 USER
 *   载荷含联系方式，明文/密文绝不入日志与异常；
 * - 捕获失败只记 ERROR（entityType + internalId，不带异常与载荷），绝不向业务写路径抛出
 *   （钩子运行在调用方事务内，含登录链路的 membership 更新）。
 *
 * @author UIAM Team
 * @since 1.0.0
 */
@Component
open class BridgeWritebackHook(
    private val identitySourceRepository: IdentitySourceRepository,
    private val bindingRepository: IdentitySourceBindingRepository,
    private val outboxRepository: IdentitySourceWritebackOutboxRepository,
    private val secretEncryptionService: SecretEncryptionService,
) : IBridgeWritebackHook {

    private val logger = LoggerFactory.getLogger(BridgeWritebackHook::class.java)

    override fun onEntityChanged(event: BridgeEntityChanged) {
        // 反回声：同步管线写库（含同步管线自身触发的 membership 写）产生的事件源自 ERP
        if (BridgeSyncContext.currentSourceId() != null) return
        try {
            // 目标解析以事件自身租户为准（登录链路 RequestContext 可能为空或携带其他租户）
            runWithTenantId(event.tenantId) { capture(event) }
        } catch (ex: Exception) {
            // 只记 entityType + internalId：异常消息/栈可能携带载荷内容（联系方式），不入日志
            logger.error(
                "writeback 事件捕获失败（不影响业务写路径）: entityType={}, internalId={}",
                event.entityType, event.internalId,
            )
        }
    }

    // ========== private ==========

    private fun capture(event: BridgeEntityChanged) {
        val entityType = event.entityType ?: return
        val targets = identitySourceRepository.listWritebackTargets(event.tenantId)
        if (targets.isEmpty()) return
        val payloadJson = wrapEncrypted(canonicalJson(event.payload))
        val now = OffsetDateTime.now()
        targets.filter { it.id != null }.sortedBy { it.id }.forEach { target ->
            enqueue(target, event, entityType, payloadJson, now)
        }
    }

    private fun enqueue(
        target: IdentitySourceEntity,
        event: BridgeEntityChanged,
        entityType: BridgeEntityType,
        payloadJson: String,
        now: OffsetDateTime,
    ) {
        val sourceId = target.id ?: return
        val knownExternalId: String?
        val stillManaged: Boolean
        when (entityType) {
            BridgeEntityType.ROLE_ASSIGNMENT -> {
                // 成员仍被该源托管 → 分配变更延续源端语义，跳过（成员 USER 绑定托管位为锚点）
                val membershipId = event.subjectMembershipId
                stillManaged = membershipId != null && (
                    bindingRepository.findByInternalIds(sourceId, BridgeEntityType.USER, listOf(membershipId))[membershipId]
                        ?.managedBySource == true
                    )
                // 行级绑定已存在（重派发场景）→ 带上既有 external_id
                knownExternalId = bindingRepository
                    .findByInternalIds(sourceId, entityType, listOf(event.internalId))[event.internalId]?.externalId
            }
            else -> {
                val binding = bindingRepository.findByInternalIds(sourceId, entityType, listOf(event.internalId))[event.internalId]
                stillManaged = binding?.managedBySource == true
                knownExternalId = binding?.externalId
            }
        }
        if (stillManaged) return
        outboxRepository.insert(
            IdentitySourceWritebackOutboxEntity(
                tenantId = event.tenantId,
                sourceId = sourceId,
                entityType = entityType,
                operation = event.operation,
                externalId = knownExternalId,
                internalId = event.internalId,
                payloadJson = payloadJson,
                status = IdentitySourceWritebackOutboxRepository.STATUS_PENDING,
                retryCount = 0,
                nextRetryAt = now,
            )
        )
    }

    /** 规范化 JSON（map 键全排序、递归），保证同载荷同密文前缀形态与稳定比对。 */
    private fun canonicalJson(payload: Map<String, Any?>): String = JSON_MAPPER.writeValueAsString(canonicalize(payload))

    private fun canonicalize(value: Any?): Any? = when (value) {
        is Map<*, *> -> TreeMap<String, Any?>().apply {
            value.forEach { (k, v) -> put(k.toString(), canonicalize(v)) }
        }
        is List<*> -> value.map { canonicalize(it) }
        else -> value
    }

    /** JSON/JSONB 列只能存合法 JSON 文档：密文以 {"enc": …} 包装，绝不裸存。 */
    private fun wrapEncrypted(canonicalJson: String): String =
        JSON_MAPPER.writeValueAsString(mapOf(ENC_KEY to secretEncryptionService.encrypt(canonicalJson)))

    private companion object {
        val JSON_MAPPER: JsonMapper = JsonMapper.builder().findAndAddModules().build()
        const val ENC_KEY = "enc"
    }
}
