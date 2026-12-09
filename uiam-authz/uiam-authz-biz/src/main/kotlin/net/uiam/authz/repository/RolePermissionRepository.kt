package net.uiam.authz.repository

import org.jooq.DSLContext
import org.springframework.stereotype.Repository
import net.uiam.authz.domain.entity.RolePermissionEntity
import net.uiam.core.repository.andTenantIdIfScoped
import net.uiam.db.tables.AuthzPermissions
import net.uiam.db.tables.AuthzRolePermissions
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset

/**
 * 角色权限关联数据访问层
 *
 * authz_role_permissions 表的 CRUD 操作
 */
@Repository
open class RolePermissionRepository(
    private val dsl: DSLContext
) {

    // 生成的类型安全表/字段（替代手写 DSL.field(DSL.name(...))）
    private val t = AuthzRolePermissions.AUTHZ_ROLE_PERMISSIONS
    private val table = t

    open fun insert(entity: RolePermissionEntity) {
        dsl.insertInto(table)
            .set(t.ID, entity.id)
            .set(t.UUID, entity.uuid)
            .set(t.TENANT_ID, entity.tenantId)
            .set(t.ROLE_ID, entity.roleId)
            .set(t.PERMISSION_ID, entity.permissionId)
            .set(t.CREATED_BY, entity.createdBy)
            .set(t.CREATED_AT, toLocalDateTime(entity.createdAt))
            .set(t.UPDATED_AT, toLocalDateTime(entity.createdAt))
            .execute()
    }

    open fun deleteByRoleId(roleId: Long) {
        dsl.deleteFrom(table)
            .where(t.ROLE_ID.eq(roleId).andTenantIdIfScoped(t))
            .execute()
    }

    open fun deleteByRoleIdAndPermissionIds(roleId: Long, permissionIds: List<Long>) {
        if (permissionIds.isEmpty()) return
        dsl.deleteFrom(table)
            .where(t.ROLE_ID.eq(roleId).andTenantIdIfScoped(t))
            .and(t.PERMISSION_ID.`in`(permissionIds))
            .execute()
    }

    /** 权限被删除时清掉指向它的全部角色挂链（权限删除是终态，无恢复路径；否则角色的权限列表与生效权限集里残留死链）。 */
    open fun deleteByPermissionId(permissionId: Long): Int =
        dsl.deleteFrom(table)
            .where(t.PERMISSION_ID.eq(permissionId).andTenantIdIfScoped(t))
            .execute()

    open fun listByRoleId(roleId: Long): List<RolePermissionEntity> {
        return dsl.select(
            t.ID,
            t.UUID,
            t.TENANT_ID,
            t.ROLE_ID,
            t.PERMISSION_ID,
            t.CREATED_BY,
            t.CREATED_AT
        )
            .from(table)
            .where(t.ROLE_ID.eq(roleId).andTenantIdIfScoped(t))
            .fetch { record ->
                RolePermissionEntity(
                    id = record.get(t.ID),
                    uuid = record.get(t.UUID),
                    tenantId = record.get(t.TENANT_ID),
                    roleId = record.get(t.ROLE_ID),
                    permissionId = record.get(t.PERMISSION_ID),
                    createdBy = record.get(t.CREATED_BY),
                    createdAt = record.get(t.CREATED_AT)?.let(::toOffsetDateTime)
                )
            }
    }

    open fun countByRoleId(roleId: Long): Long {
        return dsl.fetchCount(
            dsl.selectOne()
                .from(table)
                .where(t.ROLE_ID.eq(roleId).andTenantIdIfScoped(t))
        ).toLong()
    }

    /**
     * 只统计指向未删除权限的挂链（角色 Resp 的 permissionCount 用）：
     * 存量死链（权限删除未级联清链的历史数据）不应计入角色可见权限数。
     * 内连接权限表主键 + 软删过滤，portable jOOQ，MySQL / PostgreSQL 双兼容。
     */
    open fun countLiveByRoleId(roleId: Long): Long {
        val p = AuthzPermissions.AUTHZ_PERMISSIONS
        return dsl.fetchCount(
            dsl.selectOne()
                .from(table)
                .join(p).on(p.ID.eq(t.PERMISSION_ID))
                .where(t.ROLE_ID.eq(roleId).andTenantIdIfScoped(t))
                .and(p.DELETED_AT.isNull)
        ).toLong()
    }

    private fun toOffsetDateTime(value: LocalDateTime): OffsetDateTime {
        return value.atOffset(ZoneOffset.UTC)
    }

    private fun toLocalDateTime(dateTime: OffsetDateTime?): LocalDateTime? {
        return dateTime?.toLocalDateTime()
    }
}
