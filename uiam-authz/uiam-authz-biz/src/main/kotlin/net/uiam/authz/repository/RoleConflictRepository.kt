package net.uiam.authz.repository

import java.time.LocalDateTime
import org.jooq.Condition
import org.jooq.DSLContext
import org.jooq.Record
import org.jooq.SortField
import org.springframework.cache.annotation.Cacheable
import org.springframework.stereotype.Repository
import net.uiam.authz.domain.entity.RoleConflictEntity
import net.uiam.authz.domain.enums.RoleConflictTypeEnum
import net.uiam.core.repository.andTenantIdIfScoped
import net.uiam.db.tables.AuthzRoleConflicts
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import tech.zhenbei.unilibs.jooq.extension.pageSelect

/**
 * 角色互斥约束 Repository（RBAC2 SoD）
 *
 * 租户边界：`authz_role_conflicts` 注册为 TENANT_WITH_GLOBAL_SENTINEL——
 * tenant_id=0 行是系统级全局约束，与租户自定义约束一并命中。
 * [findActiveConflicts] 是 SSD/DSD 判定热路径，带缓存（管理端写路径负责 evict）。
 * 本表无软删列（硬删，见表 remarks），查询不带 DELETED_AT 谓词。
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
@Repository
open class RoleConflictRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator
) {

    private val t = AuthzRoleConflicts.AUTHZ_ROLE_CONFLICTS
    private val allFields = t.fields()

    /**
     * 按 uuid 查约束
     */
    open fun findByUuid(uuid: String): RoleConflictEntity? {
        if (uuid.isBlank()) {
            return null
        }
        return dsl.select(*allFields)
            .from(t)
            .where(t.UUID.eq(uuid).andTenantIdIfScoped(t))
            .limit(1)
            .fetchOne(::mapConflict)
    }

    /**
     * 热路径：某租户（含 tenant_id=0 全局）某类型的全部启用约束
     *
     * 缓存 key 以 0 归一 null tenant（无租户上下文的调用方仍命中系统级全局约束）；
     * 管理端 create/update/delete 后必须 evict `authz:role-conflicts` 区域。
     */
    @Cacheable(cacheNames = ["authz:role-conflicts"], key = "(#tenantId ?: 0) + ':' + #type")
    open fun findActiveConflicts(tenantId: Long?, type: RoleConflictTypeEnum): List<RoleConflictEntity> {
        val tenantCondition: Condition = if (tenantId != null) {
            t.TENANT_ID.eq(tenantId).or(t.TENANT_ID.eq(0L))
        } else {
            t.TENANT_ID.eq(0L)
        }
        return dsl.select(*allFields)
            .from(t)
            .where(
                tenantCondition
                    .and(t.CONFLICT_TYPE.eq(type.code))
                    .and(t.ENABLED)
            )
            .orderBy(t.ID.desc())
            .fetch(::mapConflict)
    }

    /**
     * 应用层唯一性守卫：同租户下同一无序对是否已有约束
     * （仅精确租户匹配——tenant_id=0 全局约束与租户局部约束允许并存，局部语义更严时以局部为准）
     */
    open fun countByPair(tenantId: Long, roleAId: Long, roleBId: Long): Int {
        return dsl.fetchCount(
            dsl.selectFrom(t).where(
                t.TENANT_ID.eq(tenantId)
                    .and(t.ROLE_A_ID.eq(roleAId))
                    .and(t.ROLE_B_ID.eq(roleBId))
            )
        )
    }

    /**
     * 插入约束（id/uuid/时间在仓储生成）
     */
    open fun insert(entity: RoleConflictEntity): RoleConflictEntity {
        val id = snowflakeIdGenerator.nextId()
        val uuid = entity.uuid ?: UuidUtils.generateV7()
        val now = LocalDateTime.now()
        dsl.insertInto(t)
            .set(t.ID, id)
            .set(t.UUID, uuid)
            .set(t.TENANT_ID, entity.tenantId)
            .set(t.ROLE_A_ID, entity.roleIdA)
            .set(t.ROLE_B_ID, entity.roleIdB)
            .set(t.CONFLICT_TYPE, entity.conflictType)
            .set(t.DESCRIPTION, entity.description)
            .set(t.ENABLED, entity.enabled)
            .set(t.CREATED_BY, entity.createdBy)
            .set(t.UPDATED_BY, entity.updatedBy)
            .set(t.CREATED_AT, now)
            .set(t.UPDATED_AT, now)
            .execute()
        entity.id = id
        entity.uuid = uuid
        entity.createdAt = now
        entity.updatedAt = now
        return entity
    }

    /**
     * 更新（类型/说明/启用；角色对不可改）
     */
    open fun update(entity: RoleConflictEntity): RoleConflictEntity {
        val now = LocalDateTime.now()
        dsl.update(t)
            .set(t.CONFLICT_TYPE, entity.conflictType)
            .set(t.DESCRIPTION, entity.description)
            .set(t.ENABLED, entity.enabled)
            .set(t.UPDATED_BY, entity.updatedBy)
            .set(t.UPDATED_AT, now)
            .where(t.ID.eq(entity.id).andTenantIdIfScoped(t))
            .execute()
        entity.updatedAt = now
        return entity
    }

    /**
     * 硬删（本表无软删，见表头说明）
     */
    open fun delete(id: Long) {
        dsl.deleteFrom(t).where(t.ID.eq(id).andTenantIdIfScoped(t)).execute()
    }

    /**
     * 管理面分页（统一查询标准入口，/admv1/role-conflicts）。
     *
     * 基线谓词（tenant，表注册 TENANT_WITH_GLOBAL_SENTINEL 经 andTenantIdIfScoped
     * 追加含全局哨兵）在仓储层强制追加；[extraCondition] 是
     * RoleConflictRsqlFilterAdapter 编译产物（filter/q），与之 AND。
     */
    open fun pageByFilter(
        extraCondition: Condition?,
        orderBy: Collection<SortField<*>>,
        pageNum: Long,
        pageSize: Long,
    ): PageResult<RoleConflictEntity> {
        var condition: Condition = t.TENANT_ID.isNotNull.andTenantIdIfScoped(t)
        extraCondition?.let { condition = condition.and(it) }
        return dsl.pageSelect(t, condition, orderBy, pageNum, pageSize, ::mapConflict, *allFields)
    }

    private fun mapConflict(record: Record): RoleConflictEntity = RoleConflictEntity(
        id = record.get(t.ID),
        uuid = record.get(t.UUID),
        tenantId = record.get(t.TENANT_ID),
        roleIdA = record.get(t.ROLE_A_ID),
        roleIdB = record.get(t.ROLE_B_ID),
        conflictType = record.get(t.CONFLICT_TYPE) ?: RoleConflictTypeEnum.SSD.code,
        description = record.get(t.DESCRIPTION),
        enabled = record.get(t.ENABLED) ?: true,
        createdBy = record.get(t.CREATED_BY),
        updatedBy = record.get(t.UPDATED_BY),
        createdAt = record.get(t.CREATED_AT),
        updatedAt = record.get(t.UPDATED_AT),
    )
}
