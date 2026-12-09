package net.uiam.authz.repository

import java.time.LocalDateTime
import org.jooq.Condition
import org.jooq.DSLContext
import org.jooq.Record
import org.jooq.SortField
import org.springframework.cache.annotation.Cacheable
import org.springframework.stereotype.Repository
import net.uiam.authz.domain.entity.AbacPolicyEntity
import net.uiam.core.repository.andTenantIdIfScoped
import net.uiam.db.tables.AuthzAbacPolicies
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import tech.zhenbei.unilibs.jooq.extension.pageSelect

/**
 * ABAC 属性策略 Repository（多模型权限系统）
 *
 * 租户边界：RequestContext 哨兵 + 显式 tenant_id 谓词双保险；
 * [findActivePolicies] 是 ABAC 模型判定的热路径，带缓存（管理端写路径负责 evict）。
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
@Repository
open class AbacPolicyRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator
) {

    private val t = AuthzAbacPolicies.AUTHZ_ABAC_POLICIES
    private val allFields = t.fields()

    /**
     * 按 uuid 查策略（未删除）
     */
    open fun findByUuid(uuid: String): AbacPolicyEntity? {
        if (uuid.isBlank()) {
            return null
        }
        return dsl.select(*allFields)
            .from(t)
            .where(t.UUID.eq(uuid).and(t.DELETED_AT.isNull).andTenantIdIfScoped(t))
            .limit(1)
            .fetchOne(::mapPolicy)
    }

    /**
     * 热路径：某作用域内全部启用策略（含租户全局，space_id IS NULL）
     *
     * 缓存 key 以 0 归一 null space；管理端 create/update/delete 后必须 evict
     * `authz:abac-policies` 区域。
     */
    @Cacheable(cacheNames = ["authz:abac-policies"], key = "#tenantId + ':' + (#spaceId ?: 0)")
    open fun findActivePolicies(tenantId: Long, spaceId: Long?): List<AbacPolicyEntity> {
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
                    .and(t.ENABLED)
                    .and(scopeCondition)
            )
            .orderBy(t.ID.desc())
            .fetch(::mapPolicy)
    }

    /**
     * 应用层唯一性守卫：同租户同作用域下同名策略计数（space_id NULL 场景 DB 约束不生效）
     */
    open fun countBySpaceAndName(
        tenantId: Long,
        spaceId: Long?,
        name: String,
        excludeUuid: String? = null,
    ): Int {
        val conditions = mutableListOf<Condition>(
            t.TENANT_ID.eq(tenantId),
            t.NAME.eq(name),
            t.DELETED_AT.isNull,
        )
        if (spaceId != null) {
            conditions += t.SPACE_ID.eq(spaceId)
        } else {
            conditions += t.SPACE_ID.isNull
        }
        if (excludeUuid != null) {
            conditions += t.UUID.ne(excludeUuid)
        }
        return dsl.fetchCount(
            dsl.selectFrom(t).where(conditions.reduce(Condition::and))
        )
    }

    /**
     * 插入策略（id/uuid/时间在仓储生成）
     */
    open fun insert(entity: AbacPolicyEntity): AbacPolicyEntity {
        val id = snowflakeIdGenerator.nextId()
        val uuid = entity.uuid ?: UuidUtils.generateV7()
        val now = LocalDateTime.now()
        dsl.insertInto(t)
            .set(t.ID, id)
            .set(t.UUID, uuid)
            .set(t.TENANT_ID, entity.tenantId)
            .set(t.SPACE_ID, entity.spaceId)
            .set(t.NAME, entity.name)
            .set(t.DESCRIPTION, entity.description)
            .set(t.EFFECT, entity.effect)
            .set(t.ACTION, entity.action)
            .set(t.RESOURCE_TYPE, entity.resourceType)
            .set(t.CONDITION, entity.condition)
            .set(t.ENABLED, entity.enabled)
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
    open fun update(entity: AbacPolicyEntity): AbacPolicyEntity {
        val now = LocalDateTime.now()
        dsl.update(t)
            .set(t.NAME, entity.name)
            .set(t.DESCRIPTION, entity.description)
            .set(t.EFFECT, entity.effect)
            .set(t.ACTION, entity.action)
            .set(t.RESOURCE_TYPE, entity.resourceType)
            .set(t.CONDITION, entity.condition)
            .set(t.ENABLED, entity.enabled)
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
     * 管理面分页（统一查询标准入口，/admv1/abac-policies）。
     *
     * 基线谓词（软删 + tenant，表注册 TENANT_AND_SPACE 经 andTenantIdIfScoped 追加）
     * 与作用域（租户全局 OR 绑定空间，由调用方传 scopeCondition）在仓储层强制追加；
     * [extraCondition] 是 AbacPolicyRsqlFilterAdapter 编译产物（filter/q），与之 AND——
     * 租户边界不可被查询语言覆盖。排序经白名单 SortField 传入。
     */
    open fun pageByFilter(
        scopeCondition: Condition?,
        extraCondition: Condition?,
        orderBy: Collection<SortField<*>>,
        pageNum: Long,
        pageSize: Long,
    ): PageResult<AbacPolicyEntity> {
        var condition: Condition = t.TENANT_ID.isNotNull.andTenantIdIfScoped(t).and(t.DELETED_AT.isNull)
        scopeCondition?.let { condition = condition.and(it) }
        extraCondition?.let { condition = condition.and(it) }
        return dsl.pageSelect(t, condition, orderBy, pageNum, pageSize, ::mapPolicy, *allFields)
    }

    private fun mapPolicy(record: Record): AbacPolicyEntity = AbacPolicyEntity(
        id = record.get(t.ID),
        uuid = record.get(t.UUID),
        tenantId = record.get(t.TENANT_ID),
        spaceId = record.get(t.SPACE_ID),
        name = record.get(t.NAME),
        description = record.get(t.DESCRIPTION),
        effect = record.get(t.EFFECT) ?: "PERMIT",
        action = record.get(t.ACTION),
        resourceType = record.get(t.RESOURCE_TYPE),
        condition = record.get(t.CONDITION),
        enabled = record.get(t.ENABLED) ?: true,
        createdBy = record.get(t.CREATED_BY),
        updatedBy = record.get(t.UPDATED_BY),
        deletedBy = record.get(t.DELETED_BY),
        createdAt = record.get(t.CREATED_AT),
        updatedAt = record.get(t.UPDATED_AT),
        deletedAt = record.get(t.DELETED_AT),
    )
}
