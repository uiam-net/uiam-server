package net.uiam.authz.repository

import java.time.LocalDateTime
import org.jooq.Condition
import org.jooq.DSLContext
import org.jooq.Record
import org.jooq.SortField
import org.springframework.cache.annotation.Cacheable
import org.springframework.stereotype.Repository
import net.uiam.authz.domain.entity.AclEntryEntity
import net.uiam.core.repository.andTenantIdIfScoped
import net.uiam.db.tables.AuthzAclEntries
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import tech.zhenbei.unilibs.jooq.extension.pageSelect

/**
 * ACL 资源授权条目 Repository（多模型权限系统）
 *
 * 租户边界：RequestContext 哨兵 + 显式 tenant_id 谓词双保险；
 * [findActiveEntries] 是 ACL 模型判定的热路径，带缓存（管理端写路径负责 evict）。
 * 过期条目（expires_at）不在此处过滤——DB now() 双库形态不同，由模型层 Kotlin 侧过滤。
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
@Repository
open class AclEntryRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator
) {

    private val t = AuthzAclEntries.AUTHZ_ACL_ENTRIES
    private val allFields = t.fields()

    /**
     * 按 uuid 查条目（未删除）
     */
    open fun findByUuid(uuid: String): AclEntryEntity? {
        if (uuid.isBlank()) {
            return null
        }
        return dsl.select(*allFields)
            .from(t)
            .where(t.UUID.eq(uuid).and(t.DELETED_AT.isNull).andTenantIdIfScoped(t))
            .limit(1)
            .fetchOne(::mapEntry)
    }

    /**
     * 热路径：某资源在作用域内的全部条目（含租户全局，space_id IS NULL）
     *
     * 缓存 key 以 0 归一 null space；管理端 create/update/delete 后必须 evict
     * `authz:acl-entries` 区域。
     */
    @Cacheable(
        cacheNames = ["authz:acl-entries"],
        key = "#tenantId + ':' + (#spaceId ?: 0) + ':' + #resourceType + ':' + #resourceUuid",
    )
    open fun findActiveEntries(
        tenantId: Long,
        spaceId: Long?,
        resourceType: String,
        resourceUuid: String,
    ): List<AclEntryEntity> {
        val scopeCondition: Condition = if (spaceId != null) {
            t.SPACE_ID.eq(spaceId).or(t.SPACE_ID.isNull)
        } else {
            t.SPACE_ID.isNull
        }
        return dsl.select(*allFields)
            .from(t)
            .where(
                t.TENANT_ID.eq(tenantId)
                    .and(t.DELETED_AT.isNull)
                    .and(t.RESOURCE_TYPE.eq(resourceType))
                    .and(t.RESOURCE_UUID.eq(resourceUuid))
                    .and(scopeCondition)
            )
            .orderBy(t.ID.desc())
            .fetch(::mapEntry)
    }

    /**
     * 管理面计数：某作用域内全部启用条目数（预检展示用，热路径之外）
     */
    open fun countActiveEntries(tenantId: Long, spaceId: Long?): Int {
        val scopeCondition: Condition = if (spaceId != null) {
            t.SPACE_ID.eq(spaceId).or(t.SPACE_ID.isNull)
        } else {
            t.SPACE_ID.isNull
        }
        return dsl.fetchCount(
            dsl.selectFrom(t).where(
                t.TENANT_ID.eq(tenantId).and(t.DELETED_AT.isNull).and(scopeCondition)
            )
        )
    }

    /**
     * 插入条目（id/uuid/时间在仓储生成）
     */
    open fun insert(entity: AclEntryEntity): AclEntryEntity {
        val id = snowflakeIdGenerator.nextId()
        val uuid = entity.uuid ?: UuidUtils.generateV7()
        val now = LocalDateTime.now()
        dsl.insertInto(t)
            .set(t.ID, id)
            .set(t.UUID, uuid)
            .set(t.TENANT_ID, entity.tenantId)
            .set(t.SPACE_ID, entity.spaceId)
            .set(t.RESOURCE_TYPE, entity.resourceType)
            .set(t.RESOURCE_UUID, entity.resourceUuid)
            .set(t.SUBJECT_TYPE, entity.subjectType)
            .set(t.SUBJECT_ID, entity.subjectId)
            .set(t.ACTION, entity.action)
            .set(t.EFFECT, entity.effect)
            .set(t.EXPIRES_AT, entity.expiresAt)
            .set(t.CREATED_BY, entity.createdBy)
            .set(t.UPDATED_BY, entity.updatedBy)
            .set(t.CREATED_AT, now)
            .set(t.UPDATED_AT, now)
            .execute()
        entity.id = id
        entity.uuid = uuid
        if (entity.createdAt == null) {
            entity.createdAt = now
            entity.updatedAt = now
        }
        return entity
    }

    /**
     * 全量更新（按 id）
     */
    open fun update(entity: AclEntryEntity): AclEntryEntity {
        val now = LocalDateTime.now()
        dsl.update(t)
            .set(t.RESOURCE_TYPE, entity.resourceType)
            .set(t.RESOURCE_UUID, entity.resourceUuid)
            .set(t.SUBJECT_TYPE, entity.subjectType)
            .set(t.SUBJECT_ID, entity.subjectId)
            .set(t.ACTION, entity.action)
            .set(t.EFFECT, entity.effect)
            .set(t.EXPIRES_AT, entity.expiresAt)
            .set(t.UPDATED_BY, entity.updatedBy)
            .set(t.UPDATED_AT, now)
            .where(t.ID.eq(entity.id).and(t.DELETED_AT.isNull).andTenantIdIfScoped(t))
            .execute()
        entity.updatedAt = now
        return entity
    }

    /**
     * 软删
     */
    open fun softDelete(id: Long, by: Long?) {
        val now = LocalDateTime.now()
        dsl.update(t)
            .set(t.DELETED_AT, now)
            .set(t.DELETED_BY, by)
            .set(t.UPDATED_AT, now)
            .where(t.ID.eq(id).and(t.DELETED_AT.isNull).andTenantIdIfScoped(t))
            .execute()
    }

    /**
     * 作用域条件（scope 筛选用）：spaceId!=null → 绑定空间 OR 租户全局；null → 全部
     */
    open fun scopeConditionOf(spaceId: Long?): Condition? = spaceId?.let {
        t.SPACE_ID.eq(it).or(t.SPACE_ID.isNull)
    }

    /**
     * 管理面分页（统一查询标准入口，/admv1/acl-entries）。
     *
     * 基线谓词（软删 + tenant，表注册 TENANT_AND_SPACE）与作用域
     * （[scopeCondition]，租户全局 OR 绑定空间）在仓储层强制追加；
     * [extraCondition] 是 AclEntryRsqlFilterAdapter 编译产物（filter/q），与之 AND。
     */
    open fun pageByFilter(
        scopeCondition: Condition?,
        extraCondition: Condition?,
        orderBy: Collection<SortField<*>>,
        pageNum: Long,
        pageSize: Long,
    ): PageResult<AclEntryEntity> {
        var condition: Condition = t.TENANT_ID.isNotNull.andTenantIdIfScoped(t).and(t.DELETED_AT.isNull)
        scopeCondition?.let { condition = condition.and(it) }
        extraCondition?.let { condition = condition.and(it) }
        return dsl.pageSelect(t, condition, orderBy, pageNum, pageSize, ::mapEntry, *allFields)
    }

    private fun mapEntry(record: Record): AclEntryEntity = AclEntryEntity(
        id = record.get(t.ID),
        uuid = record.get(t.UUID),
        tenantId = record.get(t.TENANT_ID),
        spaceId = record.get(t.SPACE_ID),
        resourceType = record.get(t.RESOURCE_TYPE),
        resourceUuid = record.get(t.RESOURCE_UUID),
        subjectType = record.get(t.SUBJECT_TYPE),
        subjectId = record.get(t.SUBJECT_ID),
        action = record.get(t.ACTION),
        effect = record.get(t.EFFECT) ?: "PERMIT",
        expiresAt = record.get(t.EXPIRES_AT),
        createdBy = record.get(t.CREATED_BY),
        updatedBy = record.get(t.UPDATED_BY),
        deletedBy = record.get(t.DELETED_BY),
        createdAt = record.get(t.CREATED_AT),
        updatedAt = record.get(t.UPDATED_AT),
        deletedAt = record.get(t.DELETED_AT),
    )
}
