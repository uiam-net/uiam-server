package net.uiam.authz.repository

import org.jooq.DSLContext
import org.springframework.stereotype.Repository
import net.uiam.authz.domain.entity.RoleDataPermissionEntity
import net.uiam.authz.domain.enums.DataScopeEnum
import net.uiam.core.repository.andTenantIdIfScoped
import net.uiam.db.tables.AuthzRoleDataPermissions
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import tools.jackson.core.type.TypeReference
import tools.jackson.databind.ObjectMapper
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset

/**
 * 角色数据权限数据访问层
 *
 * authz_role_data_permissions 表的读写；当前只使用 resource_type='*' 通用档
 * （每角色至多一条），按角色整体替换写入。
 */
@Repository
open class RoleDataPermissionRepository(
    private val dsl: DSLContext,
    private val objectMapper: ObjectMapper,
    private val snowflakeIdGenerator: SnowflakeIdGenerator
) {

    private val t = AuthzRoleDataPermissions.AUTHZ_ROLE_DATA_PERMISSIONS
    private val table = t

    /**
     * 以通用档整体替换角色的数据范围配置（删旧插新；事务由调用方保证）。
     *
     * @param scope 新数据范围；orgUuids 仅 CUSTOM 使用，其余档位清空 scope_value
     */
    open fun replaceGenericScope(
        roleId: Long,
        tenantId: Long?,
        scope: DataScopeEnum,
        orgUuids: List<String>,
        operatorId: Long?
    ) {
        dsl.deleteFrom(table)
            .where(t.ROLE_ID.eq(roleId).andTenantIdIfScoped(t))
            .and(t.RESOURCE_TYPE.eq(RoleDataPermissionEntity.RESOURCE_TYPE_ALL))
            .execute()

        if (scope == DataScopeEnum.CUSTOM && orgUuids.isEmpty()) {
            // CUSTOM 但未选组织：等价于不落行，读取侧按 SELF 兜底
            return
        }

        val now = LocalDateTime.now()
        dsl.insertInto(table)
            .set(t.ID, snowflakeIdGenerator.nextId())
            .set(t.UUID, UuidUtils.generateV7())
            .set(t.RESOURCE_TYPE, RoleDataPermissionEntity.RESOURCE_TYPE_ALL)
            .set(t.SCOPE_TYPE, scope.name)
            .set(t.SCOPE_VALUE, encodeScopeValue(scope, orgUuids))
            .set(t.TENANT_ID, tenantId ?: 0L)
            .set(t.ROLE_ID, roleId)
            .set(t.CREATED_BY, operatorId)
            .set(t.CREATED_AT, now)
            .set(t.UPDATED_AT, now)
            .execute()
    }

    /** 查询单角色通用档配置 */
    open fun findGenericByRoleId(roleId: Long): RoleDataPermissionEntity? {
        return findByRoleIds(listOf(roleId))[roleId]
    }

    /** 批量查询角色通用档配置（roleId → 配置；无配置的角色不在 map 中） */
    open fun findByRoleIds(roleIds: List<Long>): Map<Long, RoleDataPermissionEntity> {
        if (roleIds.isEmpty()) {
            return emptyMap()
        }
        return dsl.select(
            t.ID,
            t.UUID,
            t.TENANT_ID,
            t.ROLE_ID,
            t.RESOURCE_TYPE,
            t.SCOPE_TYPE,
            t.SCOPE_VALUE,
            t.CREATED_BY,
            t.CREATED_AT,
            t.UPDATED_AT
        )
            .from(table)
            .where(t.ROLE_ID.`in`(roleIds))
            .and(t.RESOURCE_TYPE.eq(RoleDataPermissionEntity.RESOURCE_TYPE_ALL))
            .fetch { record ->
                val roleId = record.get(t.ROLE_ID) ?: return@fetch null
                roleId to RoleDataPermissionEntity(
                    id = record.get(t.ID),
                    uuid = record.get(t.UUID),
                    tenantId = record.get(t.TENANT_ID),
                    roleId = roleId,
                    resourceType = record.get(t.RESOURCE_TYPE),
                    scopeType = record.get(t.SCOPE_TYPE),
                    scopeValue = record.get(t.SCOPE_VALUE),
                    createdBy = record.get(t.CREATED_BY),
                    createdAt = record.get(t.CREATED_AT)?.let(::toOffsetDateTime),
                    updatedAt = record.get(t.UPDATED_AT)?.let(::toOffsetDateTime)
                )
            }
            .filterNotNull()
            .toMap()
    }

    /** 删除角色全部数据权限配置（角色删除级联） */
    open fun deleteByRoleId(roleId: Long) {
        dsl.deleteFrom(table)
            .where(t.ROLE_ID.eq(roleId).andTenantIdIfScoped(t))
            .execute()
    }

    /** 解析 CUSTOM 的组织 uuid 列表（非 CUSTOM 或解析失败返回空表） */
    open fun decodeOrgUuids(entity: RoleDataPermissionEntity?): List<String> {
        if (entity == null || entity.toScopeEnum() != DataScopeEnum.CUSTOM) {
            return emptyList()
        }
        val raw = entity.scopeValue ?: return emptyList()
        return try {
            objectMapper.readValue(raw, object : TypeReference<List<String>>() {})
        } catch (e: Exception) {
            emptyList()
        }
    }

    private fun encodeScopeValue(scope: DataScopeEnum, orgUuids: List<String>): String? {
        if (scope != DataScopeEnum.CUSTOM) {
            return null
        }
        return objectMapper.writeValueAsString(orgUuids)
    }

    private fun toOffsetDateTime(value: LocalDateTime): OffsetDateTime {
        return value.atOffset(ZoneOffset.UTC)
    }
}
