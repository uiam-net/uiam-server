package net.uiam.core.repository

import org.jooq.Condition
import org.jooq.DSLContext
import org.jooq.Record
import org.springframework.stereotype.Repository
import net.uiam.core.domain.entity.IdentitySourceBindingEntity
import net.uiam.core.domain.enums.bridge.BridgeEntityType
import net.uiam.db.tables.AuthzSubjectRoles
import net.uiam.db.tables.IdentitySourceBindings
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset

/**
 * 身份源实体绑定仓储（identity_source_bindings，桥接域）。
 *
 * ERP 外部实体（external_id）与 UIAM 内部实体（internal_id）的映射读写。
 * 每条语句追加租户谓词（显式 tenantId 参数 + [andTenantIdIfScoped] 双保险）。
 *
 * @author UIAM Team
 * @since 1.0.0
 */
@Repository
open class IdentitySourceBindingRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator,
) {

    private val t = IdentitySourceBindings.IDENTITY_SOURCE_BINDINGS
    private val table = t
    private val allFields = t.fields()

    /**
     * 按外部标识查绑定（同步落库 upsert 入口）。
     */
    open fun findByExternalId(sourceId: Long, entityType: BridgeEntityType, externalId: String): IdentitySourceBindingEntity? {
        return dsl.select(*allFields)
            .from(table)
            .where(
                t.SOURCE_ID.eq(sourceId)
                    .and(t.ENTITY_TYPE.eq(entityType.code))
                    .and(t.EXTERNAL_ID.eq(externalId))
                    .andTenantIdIfScoped(t)
            )
            .limit(1)
            .fetchOne(::map)
    }

    /**
     * 按内部 id 集合查绑定，键为 internalId。
     */
    open fun findByInternalIds(sourceId: Long, entityType: BridgeEntityType, internalIds: Collection<Long>): Map<Long, IdentitySourceBindingEntity> {
        if (internalIds.isEmpty()) return emptyMap()
        return dsl.select(*allFields)
            .from(table)
            .where(
                t.SOURCE_ID.eq(sourceId)
                    .and(t.ENTITY_TYPE.eq(entityType.code))
                    .and(t.INTERNAL_ID.`in`(internalIds))
                    .andTenantIdIfScoped(t)
            )
            .fetch(::map)
            .associateBy { requireNotNull(it.internalId) }
    }

    /**
     * [internalIds] 中被源端托管的内部 id 子集（只读锁的数据源）。
     */
    open fun findManagedInternalIds(tenantId: Long, entityType: BridgeEntityType, internalIds: Collection<Long>): Set<Long> {
        if (internalIds.isEmpty()) return emptySet()
        return dsl.select(t.INTERNAL_ID)
            .from(table)
            .where(
                t.TENANT_ID.eq(tenantId)
                    .and(t.ENTITY_TYPE.eq(entityType.code))
                    .and(t.MANAGED_BY_SOURCE.eq(true))
                    .and(t.INTERNAL_ID.`in`(internalIds))
                    .andTenantIdIfScoped(t)
            )
            .fetch(t.INTERNAL_ID)
            .toSet()
    }

    /**
     * [internalIds] 中已被该租户内任一身份源绑定的内部 id 子集（不区分 managed_by_source——
     * 被 claim 的绑定同样是绑定）。同步管线接管（adoption）冲突判定的数据源：
     * 命中即「同自然键对象已由其他身份源绑定」，禁止再建第二条绑定。
     * 走既有索引 idx_source_bindings_internal (tenant_id, entity_type, internal_id)。
     */
    open fun findBoundInternalIds(tenantId: Long, entityType: BridgeEntityType, internalIds: Collection<Long>): Set<Long> {
        if (internalIds.isEmpty()) return emptySet()
        return dsl.select(t.INTERNAL_ID)
            .from(table)
            .where(
                t.TENANT_ID.eq(tenantId)
                    .and(t.ENTITY_TYPE.eq(entityType.code))
                    .and(t.INTERNAL_ID.`in`(internalIds))
                    .andTenantIdIfScoped(t)
            )
            .fetch(t.INTERNAL_ID)
            .toSet()
    }

    /**
     * 指定租户内、单个内部 id 的跨源 USER 绑定（透传认证验密的数据源）。
     *
     * 登录链路 RequestContext 可能为空或携带其他租户（/v1/login、FlowEngine、OIDC password
     * grant），显式 tenantId 参数是唯一权威谓词；调用方（PassThroughPasswordVerifier）以
     * runWithTenantId(membership.tenantId) 保证上下文租户与之一致，双保险恒等价于显式谓词。
     * 走既有索引 idx_source_bindings_internal (tenant_id, entity_type, internal_id)。
     */
    open fun findByInternalIdAcrossSources(tenantId: Long, entityType: BridgeEntityType, internalId: Long): List<IdentitySourceBindingEntity> {
        return dsl.select(*allFields)
            .from(table)
            .where(
                t.TENANT_ID.eq(tenantId)
                    .and(t.ENTITY_TYPE.eq(entityType.code))
                    .and(t.INTERNAL_ID.eq(internalId))
                    .andTenantIdIfScoped(t)
            )
            .fetch(::map)
    }

    /**
     * 指定成员在指定空间内、被源端托管且经 `authz_subject_roles` 直接分配（DIRECT）的角色 id 集合。
     *
     * 联接语义：identity_source_bindings.internal_id = authz_subject_roles.id
     * （entity_type = role_assignment 的绑定内部 id 是 subject-roles 行 id）；
     * 空间谓词作用在 subject-roles 侧：spaceId != null → space_id = ?，否则 space_id IS NULL（租户全局角色）。
     */
    open fun findManagedDirectAssignmentRoleIds(tenantId: Long, membershipId: Long, spaceId: Long?): Set<Long> {
        val sr = AuthzSubjectRoles.AUTHZ_SUBJECT_ROLES
        val spaceCondition: Condition = if (spaceId != null) sr.SPACE_ID.eq(spaceId) else sr.SPACE_ID.isNull
        return dsl.selectDistinct(sr.ROLE_ID)
            .from(table)
            .join(sr).on(t.INTERNAL_ID.eq(sr.ID))
            .where(
                t.TENANT_ID.eq(tenantId)
                    .and(t.ENTITY_TYPE.eq(BridgeEntityType.ROLE_ASSIGNMENT.code))
                    .and(t.MANAGED_BY_SOURCE.eq(true))
                    .andTenantIdIfScoped(t)
                    .and(sr.SUBJECT_TYPE.eq(SUBJECT_TYPE_USER))
                    .and(sr.SUBJECT_ID.eq(membershipId))
                    .and(sr.SOURCE_TYPE.eq(SOURCE_TYPE_DIRECT))
                    .and(sr.DELETED_AT.isNull)
                    .and(spaceCondition)
                    .andTenantIdIfScoped(sr)
            )
            .fetch(sr.ROLE_ID)
            .toSet()
    }

    open fun insert(entity: IdentitySourceBindingEntity): Int {
        prepareForInsert(entity)
        return dsl.insertInto(table)
            .set(t.ID, entity.id)
            .set(t.UUID, entity.uuid)
            .set(t.TENANT_ID, entity.tenantId)
            .set(t.SPACE_ID, entity.spaceId)
            .set(t.SOURCE_ID, entity.sourceId)
            .set(t.ENTITY_TYPE, entity.entityType?.code)
            .set(t.EXTERNAL_ID, entity.externalId)
            .set(t.INTERNAL_ID, entity.internalId)
            .set(t.MANAGED_BY_SOURCE, entity.managedBySource)
            .set(t.PAYLOAD_HASH, entity.payloadHash)
            .set(t.PENDING_PARENT_EXTERNAL_ID, entity.pendingParentExternalId)
            .set(t.PENDING_LEADER_EXTERNAL_ID, entity.pendingLeaderExternalId)
            .set(t.LAST_SYNCED_AT, toLocalDateTime(entity.lastSyncedAt))
            .set(t.CREATED_BY, entity.createdBy)
            .set(t.UPDATED_BY, entity.updatedBy)
            .set(t.CREATED_AT, toLocalDateTime(entity.createdAt))
            .set(t.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .execute()
    }

    /**
     * 同步落库成功回写：负载哈希 + 最近同步时间（payloadHash = null 表示清除变更检测基线）。
     */
    open fun markSynced(id: Long, payloadHash: String?, lastSyncedAt: OffsetDateTime): Int {
        return dsl.update(table)
            .set(t.PAYLOAD_HASH, payloadHash)
            .set(t.LAST_SYNCED_AT, toLocalDateTime(lastSyncedAt))
            .set(t.UPDATED_AT, toLocalDateTime(OffsetDateTime.now()))
            .where(t.ID.eq(id).andTenantIdIfScoped(t))
            .execute()
    }

    /**
     * 重绑内部实体（接管/重建路径把绑定换指到新内部对象）。
     */
    open fun updateInternalId(id: Long, internalId: Long): Int {
        return dsl.update(table)
            .set(t.INTERNAL_ID, internalId)
            .set(t.UPDATED_AT, toLocalDateTime(OffsetDateTime.now()))
            .where(t.ID.eq(id).andTenantIdIfScoped(t))
            .execute()
    }

    /**
     * 托管开关批量切换。
     *
     * @param entityType null = 该源全部实体类型
     * @param internalIds null = 该源全部绑定；非 null 仅限列表内（空列表匹配不到任何行）
     */
    open fun setManaged(sourceId: Long, entityType: BridgeEntityType?, internalIds: Collection<Long>?, managed: Boolean): Int {
        var condition = t.SOURCE_ID.eq(sourceId).andTenantIdIfScoped(t)
        entityType?.let { condition = condition.and(t.ENTITY_TYPE.eq(it.code)) }
        internalIds?.let { condition = condition.and(t.INTERNAL_ID.`in`(it)) }
        return dsl.update(table)
            .set(t.MANAGED_BY_SOURCE, managed)
            .set(t.UPDATED_AT, toLocalDateTime(OffsetDateTime.now()))
            .where(condition)
            .execute()
    }

    /**
     * 待解析外部引用（接管/重建路径先落 pending，父/主管绑定就绪后回填）。
     * 两参均可 null = 清除。
     */
    open fun setPendingRefs(id: Long, parentId: String?, leaderId: String?): Int {
        return dsl.update(table)
            .set(t.PENDING_PARENT_EXTERNAL_ID, parentId)
            .set(t.PENDING_LEADER_EXTERNAL_ID, leaderId)
            .set(t.UPDATED_AT, toLocalDateTime(OffsetDateTime.now()))
            .where(t.ID.eq(id).andTenantIdIfScoped(t))
            .execute()
    }

    /**
     * 存在任一待解析外部引用的绑定（解析器按源+实体类型消费）。
     */
    open fun listWithPendingRefs(sourceId: Long, entityType: BridgeEntityType): List<IdentitySourceBindingEntity> {
        return dsl.select(*allFields)
            .from(table)
            .where(
                t.SOURCE_ID.eq(sourceId)
                    .and(t.ENTITY_TYPE.eq(entityType.code))
                    .and(
                        t.PENDING_PARENT_EXTERNAL_ID.isNotNull
                            .or(t.PENDING_LEADER_EXTERNAL_ID.isNotNull)
                    )
                    .andTenantIdIfScoped(t)
            )
            .fetch(::map)
    }

    /**
     * internalId → externalId 映射（回写时把内部对象换算成源端标识）。
     */
    open fun findExternalIds(sourceId: Long, entityType: BridgeEntityType, internalIds: Collection<Long>): Map<Long, String> {
        if (internalIds.isEmpty()) return emptyMap()
        return dsl.select(t.INTERNAL_ID, t.EXTERNAL_ID)
            .from(table)
            .where(
                t.SOURCE_ID.eq(sourceId)
                    .and(t.ENTITY_TYPE.eq(entityType.code))
                    .and(t.INTERNAL_ID.`in`(internalIds))
                    .andTenantIdIfScoped(t)
            )
            .fetch { record -> record.get(t.INTERNAL_ID) to record.get(t.EXTERNAL_ID) }
            .filter { (internalId, externalId) -> internalId != null && externalId != null }
            .toMap()
    }

    /**
     * 按 uuid 集合查绑定（claim 按 uuids 接管 role_assignment：uuids 语义为绑定 uuid）。
     */
    open fun findByUuids(sourceId: Long, entityType: BridgeEntityType, uuids: Collection<String>): List<IdentitySourceBindingEntity> {
        if (uuids.isEmpty()) return emptyList()
        return dsl.select(*allFields)
            .from(table)
            .where(
                t.SOURCE_ID.eq(sourceId)
                    .and(t.ENTITY_TYPE.eq(entityType.code))
                    .and(t.UUID.`in`(uuids))
                    .andTenantIdIfScoped(t)
            )
            .fetch(::map)
    }

    /**
     * 源下绑定条数（deleteSource 的删除前置校验）。
     */
    open fun countBySource(sourceId: Long): Int {
        return dsl.fetchCount(
            dsl.selectOne()
                .from(table)
                .where(t.SOURCE_ID.eq(sourceId).andTenantIdIfScoped(t))
        )
    }

    open fun changeExternalId(sourceId: Long, id: Long, externalId: String): Int =
        dsl.update(table).set(t.EXTERNAL_ID, externalId)
            .set(t.UPDATED_AT, toLocalDateTime(OffsetDateTime.now()))
            .where(t.SOURCE_ID.eq(sourceId).and(t.ID.eq(id)).andTenantIdIfScoped(t))
            .execute()

    open fun deleteBinding(sourceId: Long, id: Long): Int =
        dsl.deleteFrom(table).where(t.SOURCE_ID.eq(sourceId).and(t.ID.eq(id)).andTenantIdIfScoped(t)).execute()

    // ========== private ==========

    private fun prepareForInsert(entity: IdentitySourceBindingEntity) {
        val now = OffsetDateTime.now()
        if (entity.id == null) entity.id = snowflakeIdGenerator.nextId()
        if (entity.uuid.isNullOrBlank()) entity.uuid = UuidUtils.generateV7()
        if (entity.lastSyncedAt == null) entity.lastSyncedAt = now
        if (entity.createdAt == null) entity.createdAt = now
        if (entity.updatedAt == null) entity.updatedAt = now
    }

    private fun map(record: Record): IdentitySourceBindingEntity {
        return IdentitySourceBindingEntity(
            id = record.get(t.ID),
            uuid = record.get(t.UUID),
            tenantId = record.get(t.TENANT_ID),
            spaceId = record.get(t.SPACE_ID),
            sourceId = record.get(t.SOURCE_ID),
            entityType = BridgeEntityType.fromWire(record.get(t.ENTITY_TYPE)),
            externalId = record.get(t.EXTERNAL_ID),
            internalId = record.get(t.INTERNAL_ID),
            managedBySource = record.get(t.MANAGED_BY_SOURCE) ?: true,
            payloadHash = record.get(t.PAYLOAD_HASH),
            pendingParentExternalId = record.get(t.PENDING_PARENT_EXTERNAL_ID),
            pendingLeaderExternalId = record.get(t.PENDING_LEADER_EXTERNAL_ID),
            lastSyncedAt = record.get(t.LAST_SYNCED_AT)?.let(::toOffsetDateTime),
            createdBy = record.get(t.CREATED_BY),
            updatedBy = record.get(t.UPDATED_BY),
            createdAt = record.get(t.CREATED_AT)?.let(::toOffsetDateTime),
            updatedAt = record.get(t.UPDATED_AT)?.let(::toOffsetDateTime),
        )
    }

    private fun toOffsetDateTime(value: LocalDateTime): OffsetDateTime {
        return value.atOffset(ZoneOffset.UTC)
    }

    private fun toLocalDateTime(dateTime: OffsetDateTime?): LocalDateTime? {
        return dateTime?.toLocalDateTime()
    }

    companion object {
        /** authz_subject_roles.subject_type：用户主体。 */
        const val SUBJECT_TYPE_USER = "USER"

        /** authz_subject_roles.source_type：直接分配。 */
        const val SOURCE_TYPE_DIRECT = "DIRECT"
    }
}
