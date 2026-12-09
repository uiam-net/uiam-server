package net.uiam.bridge.sync

import org.springframework.stereotype.Service
import net.uiam.core.domain.entity.IdentitySourceBindingEntity
import net.uiam.core.domain.entity.IdentitySourceEntity
import net.uiam.core.domain.enums.bridge.BridgeEntityType
import net.uiam.core.domain.enums.bridge.SovereigntyMode
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.repository.IdentitySourceBindingRepository
import java.security.MessageDigest
import java.time.OffsetDateTime
import java.util.TreeMap
import tools.jackson.databind.json.JsonMapper

/**
 * 同步条目共享规则（legacy ERP sidecar bridge，五类实体 Handler 公共底座）
 *
 * - 变更检测：`payloadHash` = 条目去掉 `external_id` 后规范化 JSON（键排序、递归）的 SHA-256；
 *   哈希相同且无待回填引用 → UNCHANGED 短路；
 * - claim 门禁：hybrid 主权下 `managed_by_source = false` 的绑定 → SKIPPED_CLAIMED；
 * - 接管（adoption）：绑定缺失但同自然键的 UIAM 对象存在时，补建绑定接管该对象；
 *   对象已被其他身份源托管 → 条目失败 `同自然键对象已由其他身份源托管`；
 * - 绑定回写：`markSynced`（哈希 + 最近同步时间）与 pending 引用列的定点更新。
 *
 * @author UIAM Team
 */
@Service
open class BridgeBindingSupport(
    private val bindingRepository: IdentitySourceBindingRepository,
) {

    // ================================ 负载哈希与字段解析 ================================

    /** 条目负载哈希：去掉 `external_id` 后规范化 JSON（键排序、递归）的 SHA-256 hex。 */
    open fun payloadHash(item: Map<String, Any?>): String =
        canonicalHash(item.filterKeys { it != "external_id" })

    /** role_assignment 条目哈希：只覆盖 `user|role|action` 三元组。 */
    open fun assignmentHash(userExternalId: String, roleExternalId: String, action: String): String =
        canonicalHash(mapOf(USER_KEY to userExternalId, ROLE_KEY to roleExternalId, ACTION_KEY to action))

    /** 规范化 JSON（map 键全排序、递归）的 SHA-256 hex。 */
    fun canonicalHash(payload: Map<String, Any?>): String {
        val json = JSON_MAPPER.writeValueAsString(canonicalize(payload))
        val digest = MessageDigest.getInstance("SHA-256").digest(json.toByteArray(Charsets.UTF_8))
        return digest.joinToString(EMPTY) { String.format("%02x", it) }
    }

    /** 递归规范化：map 转 TreeMap（键排序），list 保持顺序，其余原样。 */
    private fun canonicalize(value: Any?): Any? = when (value) {
        is Map<*, *> -> TreeMap<String, Any?>().apply {
            value.forEach { (k, v) -> put(k.toString(), canonicalize(v)) }
        }
        is List<*> -> value.map { canonicalize(it) }
        else -> value
    }

    /** 必填字符串字段（缺失/空白 → validation_error，失败单条条目不失败整批）。 */
    fun requiredText(item: Map<String, Any?>, key: String): String =
        text(item, key)?.takeIf { it.isNotBlank() }
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "缺少必填字段: $key")

    /** 可选字符串字段（数字等其他标量转字符串展示值）。 */
    fun text(item: Map<String, Any?>, key: String): String? = item[key]?.toString()

    /** 可选整数字段。 */
    fun intOrNull(item: Map<String, Any?>, key: String): Int? = (item[key] as? Number)?.toInt()

    /** 可选字符串数组字段（键存在但不是数组 → validation_error）。 */
    @Suppress("UNCHECKED_CAST")
    fun stringList(item: Map<String, Any?>, key: String): List<String>? {
        val raw = item[key] ?: return null
        val list = raw as? List<Any?> ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "字段 $key 必须是数组")
        return list.map { it?.toString() ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "字段 $key 含空元素") }
    }

    /** 可选字符串键 map 字段（键存在但不是对象 → validation_error）。 */
    @Suppress("UNCHECKED_CAST")
    fun stringMap(item: Map<String, Any?>, key: String): Map<String, Any?>? {
        val raw = item[key] ?: return null
        val map = raw as? Map<Any?, Any?> ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "字段 $key 必须是对象")
        return map.entries.associate { (k, v) -> k.toString() to v }
    }

    /**
     * active|disabled 状态字段 → 1|0；键缺失返回 null（更新路径 = 不动状态）；
     * 其他值 → validation_error。
     */
    fun statusInt(item: Map<String, Any?>): Int? = when (val raw = item[STATUS_KEY]) {
        null -> null
        STATUS_ACTIVE -> STATUS_ENABLED
        STATUS_DISABLED -> STATUS_DISABLED_INT
        else -> throwError(ErrorCodeEnum.VALIDATION_ERROR, "status 必须是 active|disabled: $raw")
    }

    // ================================ 共享绑定规则 ================================

    /** hybrid 主权下被 UIAM claim（managed_by_source = false）的绑定 → 跳过同步。 */
    open fun isClaimed(source: IdentitySourceEntity, binding: IdentitySourceBindingEntity): Boolean =
        source.sovereigntyMode == SovereigntyMode.HYBRID && !binding.managedBySource

    /** 哈希未变且无待回填引用 → UNCHANGED。 */
    open fun isUnchanged(binding: IdentitySourceBindingEntity, hash: String): Boolean =
        binding.payloadHash == hash &&
            binding.pendingParentExternalId == null &&
            binding.pendingLeaderExternalId == null

    /**
     * 绑定解析共享入口：既有绑定（claimed/unchanged 判定）→ 接管（adoption）→ 全新。
     *
     * @param findNaturalKey 同自然键存量对象查找（user: external_id；org/role/permission: code；
     *   role_assignment 无自然键传 null）；返回对象内部 id 或 null。
     */
    open fun lookupBinding(
        source: IdentitySourceEntity,
        entityType: BridgeEntityType,
        externalId: String,
        hash: String,
        findNaturalKey: (() -> Long?)? = null,
    ): BridgeBindingLookup {
        val existing = findByExternalId(source, entityType, externalId)
        if (existing != null) {
            if (isClaimed(source, existing)) {
                return BridgeBindingLookup(existing, adopted = false, outcome = BridgeUpsertOutcome.SKIPPED_CLAIMED)
            }
            if (isUnchanged(existing, hash)) {
                return BridgeBindingLookup(existing, adopted = false, outcome = BridgeUpsertOutcome.UNCHANGED)
            }
            return BridgeBindingLookup(existing, adopted = false, outcome = null)
        }
        // 接管：同自然键存量对象存在且未被其他身份源托管 → 补建绑定接管
        val naturalKey = findNaturalKey?.invoke()
        if (naturalKey != null) {
            assertNotManagedByOtherSource(source, entityType, naturalKey)
            val binding = insertBinding(source, entityType, externalId, naturalKey, hash)
            return BridgeBindingLookup(binding, adopted = true, outcome = null)
        }
        return BridgeBindingLookup(null, adopted = false, outcome = null)
    }

    /** 对象已被任一身份源绑定（含被 claim 的 managed=false 绑定）→ 条目失败（不泄露来源细节，文案固定）。 */
    private fun assertNotManagedByOtherSource(source: IdentitySourceEntity, entityType: BridgeEntityType, internalId: Long) {
        val tenantId = source.tenantId ?: return
        val bound = bindingRepository.findBoundInternalIds(tenantId, entityType, listOf(internalId))
        throwError(
            should = bound.isNotEmpty(),
            errorCode = ErrorCodeEnum.VALIDATION_ERROR,
            MANAGED_BY_OTHER_SOURCE_MESSAGE,
        )
    }

    // ================================ 绑定读写 ================================

    open fun findByExternalId(
        source: IdentitySourceEntity,
        entityType: BridgeEntityType,
        externalId: String,
    ): IdentitySourceBindingEntity? = bindingRepository.findByExternalId(source.id!!, entityType, externalId)

    /** 内部 id → 绑定映射（条目更新路径判定过期关系是否归本源管）。 */
    open fun findByInternalIds(
        source: IdentitySourceEntity,
        entityType: BridgeEntityType,
        internalIds: Collection<Long>,
    ): Map<Long, IdentitySourceBindingEntity> = bindingRepository.findByInternalIds(source.id!!, entityType, internalIds)

    /**
     * 补建绑定（新建对象或接管存量对象）；managed_by_source = true（源端托管）。
     */
    open fun insertBinding(
        source: IdentitySourceEntity,
        entityType: BridgeEntityType,
        externalId: String,
        internalId: Long,
        payloadHash: String,
        pendingParentExternalId: String? = null,
        pendingLeaderExternalId: String? = null,
    ): IdentitySourceBindingEntity {
        val binding = IdentitySourceBindingEntity(
            tenantId = source.tenantId,
            spaceId = source.spaceId,
            sourceId = source.id,
            entityType = entityType,
            externalId = externalId,
            internalId = internalId,
            managedBySource = true,
            payloadHash = payloadHash,
            pendingParentExternalId = pendingParentExternalId,
            pendingLeaderExternalId = pendingLeaderExternalId,
            lastSyncedAt = OffsetDateTime.now(),
        )
        bindingRepository.insert(binding)
        return binding
    }

    /** 同步落库成功回写：负载哈希 + 最近同步时间。 */
    open fun markSynced(bindingId: Long, payloadHash: String) {
        bindingRepository.markSynced(bindingId, payloadHash, OffsetDateTime.now())
    }

    /** 重绑内部实体（role_assignment 行被本地重建时换指 subject-roles id）。 */
    open fun updateInternalId(bindingId: Long, internalId: Long) {
        bindingRepository.updateInternalId(bindingId, internalId)
    }

    /** pending 引用列定点更新（与既有值相同则跳过写）。 */
    open fun setPendingRefsIfChanged(binding: IdentitySourceBindingEntity, pendingParent: String?, pendingLeader: String?) {
        if (binding.pendingParentExternalId != pendingParent || binding.pendingLeaderExternalId != pendingLeader) {
            bindingRepository.setPendingRefs(binding.id!!, pendingParent, pendingLeader)
        }
    }

    /**
     * 绑定解析结果：[binding] 为 null = 全新创建路径；[outcome] 非 null = 短路返回。
     */
    data class BridgeBindingLookup(
        val binding: IdentitySourceBindingEntity?,
        val adopted: Boolean,
        val outcome: BridgeUpsertOutcome?,
    )

    private companion object {
        val JSON_MAPPER: JsonMapper = JsonMapper.builder().findAndAddModules().build()

        const val EMPTY = ""
        const val STATUS_KEY = "status"
        const val STATUS_ACTIVE = "active"
        const val STATUS_DISABLED = "disabled"
        const val STATUS_ENABLED = 1
        const val STATUS_DISABLED_INT = 0
        const val USER_KEY = "user"
        const val ROLE_KEY = "role"
        const val ACTION_KEY = "action"
        const val MANAGED_BY_OTHER_SOURCE_MESSAGE = "同自然键对象已由其他身份源托管"
    }
}
