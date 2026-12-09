package net.uiam.authz.repository

import org.jooq.Condition
import org.jooq.DSLContext
import org.jooq.Record
import org.jooq.SortField
import org.jooq.impl.DSL
import org.springframework.stereotype.Repository
import net.uiam.authz.domain.entity.RoleEntity
import net.uiam.authz.domain.enums.RoleTypeEnum
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.jooq.extension.pageSelect
import net.uiam.core.context.RequestContext
import net.uiam.core.repository.andTenantIdIfScoped
import net.uiam.db.tables.AuthzPermissions
import net.uiam.db.tables.AuthzRolePermissions
import net.uiam.db.tables.AuthzRoles
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset

/**
 * 角色数据访问层
 *
 * 为角色查询提供基于 jOOQ 的数据访问。
 */
@Repository
open class RoleRepository(
    private val dsl: DSLContext
) {

    // 生成的类型安全表/字段（替代手写 DSL.field(DSL.name(...))）
    private val t = AuthzRoles.AUTHZ_ROLES
    private val table = t
    private val allFields = t.fields()

    // Instance-level convenience accessors（保留外部消费者使用的 simple* getter，委托给生成字段）
    // 注意：生成的字段为表限定（AUTHZ_ROLES.*），在单表 page/list 场景与原 bare-string 行为一致。
    val roleFields get() = allFields
    val simpleIdField get() = t.ID
    val simpleUuidField get() = t.UUID
    val simpleTenantIdField get() = t.TENANT_ID
    val simpleCodeField get() = t.CODE
    val simpleNameField get() = t.NAME
    val simpleDescriptionField get() = t.DESCRIPTION
    val simpleTypeField get() = t.TYPE
    val simpleLevelField get() = t.LEVEL
    val simpleAllPermissionsScopeField get() = t.ALL_PERMISSIONS_SCOPE
    val simpleIsBuiltinField get() = t.IS_BUILTIN
    val simpleStatusField get() = t.STATUS
    val simpleDeletedAtField get() = t.DELETED_AT
    val simpleCreatedAtField get() = t.CREATED_AT
    val simpleUpdatedAtField get() = t.UPDATED_AT
    val simpleRoleFields get() = allFields

    open fun findById(id: Long): RoleEntity? {
        return dsl.select(*allFields)
            .from(table)
            .where(t.ID.eq(id).andTenantIdIfScoped(t))
            .limit(1)
            .fetchOne(::mapRole)
    }

    /**
     * 分配路径按 id 取角色：内置全局角色（tenant_id=0）对任何租户上下文可见、可绑定。
     * 与角色加载侧语义一致（subject_roles 从任意租户引用全局内置角色，如 bootstrap
     * 管理员绑定 tenant_admin）；严格作用域的 CRUD 读仍走 [findById]。
     */
    open fun findByIdForBinding(id: Long): RoleEntity? {
        val tenantCondition = RequestContext.getTenantId()
            ?.let { current -> t.TENANT_ID.eq(0L).or(t.TENANT_ID.eq(current)) }
            ?: return findById(id)
        return dsl.select(*allFields)
            .from(table)
            .where(t.ID.eq(id).and(t.DELETED_AT.isNull).and(tenantCondition))
            .limit(1)
            .fetchOne(::mapRole)
    }

    open fun findByUuid(uuid: String, tenantId: Long? = null, activeOnly: Boolean = false): RoleEntity? {
        if (uuid.isBlank()) {
            return null
        }

        val conditions = mutableListOf<Condition>(
            t.UUID.eq(uuid),
            t.DELETED_AT.isNull
        )
        if (tenantId != null) {
            conditions += t.TENANT_ID.eq(tenantId)
        }
        if (activeOnly) {
            conditions += t.STATUS.eq(1.toShort())
        }

        return dsl.select(*allFields)
            .from(table)
            .where(conditions.reduce(Condition::and))
            .limit(1)
            .fetchOne(::mapRole)
    }

    /**
     * 批量按 id 取角色（绑定可见性：内置全局 tenant_id=0 + 当前租户，与
     * [findByIdForBinding] 同语义）。SoD 约束管理面解析 role 简引用用。
     */
    open fun findRolesByIdsForBinding(roleIds: List<Long>): List<RoleEntity> {
        if (roleIds.isEmpty()) {
            return emptyList()
        }
        val tenantCondition = RequestContext.getTenantId()
            ?.let { current -> t.TENANT_ID.eq(0L).or(t.TENANT_ID.eq(current)) }
            ?: DSL.trueCondition()
        return dsl.select(*allFields)
            .from(table)
            .where(t.ID.`in`(roleIds).and(t.DELETED_AT.isNull).and(tenantCondition))
            .fetch(::mapRole)
    }

    open fun findByUuids(uuids: List<String>): List<RoleEntity> {
        val normalized = uuids.mapNotNull { it.trim().takeIf(String::isNotBlank) }.distinct()
        if (normalized.isEmpty()) {
            return emptyList()
        }

        return dsl.select(*allFields)
            .from(table)
            .where(t.UUID.`in`(normalized).andTenantIdIfScoped(t))
            .and(t.DELETED_AT.isNull)
            .fetch(::mapRole)
    }

    open fun findRolesByIds(roleIds: List<Long>): List<RoleEntity> {
        if (roleIds.isEmpty()) {
            return emptyList()
        }

        return dsl.select(*allFields)
            .from(table)
            .where(t.ID.`in`(roleIds).andTenantIdIfScoped(t))
            .and(t.DELETED_AT.isNull)
            .fetch(::mapRole)
    }

    open fun countByType(tenantId: Long): Map<String, Long> {
        return dsl.select(t.TYPE, DSL.count())
            .from(table)
            .where(t.TENANT_ID.eq(tenantId))
            .and(t.DELETED_AT.isNull)
            .groupBy(t.TYPE)
            .fetch()
            .associate { record ->
                (record.get(t.TYPE) ?: "") to (record.get(1, Long::class.java) ?: 0L)
            }
    }

    /**
     * 查询角色关联的权限（通过 role_permissions JOIN）
     */
    open fun findPermissionsByRoleIds(roleIds: List<Long>): List<net.uiam.authz.domain.entity.PermissionEntity> {
        if (roleIds.isEmpty()) {
            return emptyList()
        }

        val p = AuthzPermissions.AUTHZ_PERMISSIONS
        val rp = AuthzRolePermissions.AUTHZ_ROLE_PERMISSIONS

        return dsl.selectDistinct(*p.fields())
            .from(p)
            .join(rp).on(rp.PERMISSION_ID.eq(p.ID))
            .where(rp.ROLE_ID.`in`(roleIds).andTenantIdIfScoped(rp))
            .and(p.DELETED_AT.isNull)
            .and(p.STATUS.eq(1.toShort()))
            .orderBy(p.SORT_ORDER.asc())
            .fetch { record ->
                net.uiam.authz.domain.entity.PermissionEntity(
                    id = record.get(p.ID),
                    uuid = record.get(p.UUID),
                    tenantId = record.get(p.TENANT_ID),
                    spaceId = record.get(p.SPACE_ID),
                    code = record.get(p.CODE),
                    name = record.get(p.NAME),
                    type = record.get(p.TYPE),
                    category = record.get(p.CATEGORY),
                    parentId = record.get(p.PARENT_ID),
                    path = record.get(p.PATH),
                    method = record.get(p.METHOD),
                    description = record.get(p.DESCRIPTION),
                    sortOrder = record.get(p.SORT_ORDER) ?: 0,
                    status = record.get(p.STATUS)?.toInt() ?: 1,
                    isSystem = record.get(p.IS_SYSTEM) ?: false,
                    deletedAt = record.get(p.DELETED_AT)?.let(::toOffsetDateTime),
                    deletedBy = record.get(p.DELETED_BY)?.toString(),
                    updatedBy = record.get(p.UPDATED_BY),
                    createdAt = record.get(p.CREATED_AT)?.let(::toOffsetDateTime),
                    updatedAt = record.get(p.UPDATED_AT)?.let(::toOffsetDateTime)
                )
            }
    }

    open fun findByCode(tenantId: Long, code: String, excludeId: Long? = null): RoleEntity? {
        val conditions = mutableListOf<Condition>(
            t.TENANT_ID.eq(tenantId),
            t.CODE.eq(code),
            t.DELETED_AT.isNull
        )
        if (excludeId != null) {
            conditions += t.ID.ne(excludeId)
        }

        return dsl.select(*allFields)
            .from(table)
            .where(conditions.reduce(Condition::and))
            .limit(1)
            .fetchOne(::mapRole)
    }

    open fun insert(entity: RoleEntity) {
        dsl.insertInto(table)
            .set(t.ID, entity.id)
            .set(t.UUID, entity.uuid)
            .set(t.TENANT_ID, entity.tenantId)
            .set(t.CODE, entity.code)
            .set(t.NAME, entity.name)
            .set(t.DESCRIPTION, entity.description)
            .set(t.TYPE, entity.type)
            .set(t.LEVEL, entity.level)
            .set(t.PARENT_ROLE_ID, entity.parentRoleId)
            .set(t.MAX_MEMBERS, entity.maxMembers)
            .set(t.ALL_PERMISSIONS_SCOPE, entity.allPermissionsScope)
            .set(t.IS_BUILTIN, entity.isBuiltin)
            .set(t.STATUS, entity.status.toShort())
            .set(t.CREATED_AT, toLocalDateTime(entity.createdAt))
            .set(t.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .execute()
    }

    open fun update(entity: RoleEntity) {
        dsl.update(table)
            .set(t.TENANT_ID, entity.tenantId)
            .set(t.CODE, entity.code)
            .set(t.NAME, entity.name)
            .set(t.DESCRIPTION, entity.description)
            .set(t.TYPE, entity.type)
            .set(t.LEVEL, entity.level)
            .set(t.PARENT_ROLE_ID, entity.parentRoleId)
            .set(t.MAX_MEMBERS, entity.maxMembers)
            .set(t.ALL_PERMISSIONS_SCOPE, entity.allPermissionsScope)
            .set(t.IS_BUILTIN, entity.isBuiltin)
            .set(t.STATUS, entity.status.toShort())
            .set(t.DELETED_AT, toLocalDateTime(entity.deletedAt))
            .set(t.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .where(t.ID.eq(entity.id).andTenantIdIfScoped(t))
            .execute()
    }

    open fun page(condition: Condition, current: Long, size: Long): PageResult<RoleEntity> {
        return dsl.pageSelect(table, condition, t.CREATED_AT.desc(), current, size, ::mapRole, *allFields)
    }

    /**
     * 角色列表（统一查询标准入口，/admv1/roles）。
     *
     * 基线谓词（软删 + tenant_id = 当前租户 OR 0）在仓储层强制追加；
     * [visibilityCondition] 是服务层的会话可见性门禁（scopeVisibilityCondition 编译产物，
     * 随调用者角色变化，无法下沉仓储）；[extraCondition] 是 RoleRsqlFilterAdapter
     * 编译产物（filter/q），三者 AND——租户边界不可被查询语言覆盖。
     * 排序经 [SortField] 白名单映射传入，默认由调用方传 DEFAULT_SORT。
     */
    open fun pageRolesByFilter(
        tenantId: Long,
        visibilityCondition: Condition?,
        extraCondition: Condition?,
        orderBy: Collection<SortField<*>>,
        pageNum: Long,
        pageSize: Long
    ): PageResult<RoleEntity> {
        var condition: Condition = t.DELETED_AT.isNull
            .and(t.TENANT_ID.eq(tenantId).or(t.TENANT_ID.eq(0L)))
        visibilityCondition?.let { condition = condition.and(it) }
        extraCondition?.let { condition = condition.and(it) }
        return dsl.pageSelect(table, condition, orderBy, pageNum, pageSize, ::mapRole, *allFields)
    }

    open fun list(condition: Condition): List<RoleEntity> {
        return dsl.select(*allFields)
            .from(table)
            .where(condition)
            .orderBy(t.CREATED_AT.desc())
            .fetch(::mapRole)
    }

    open fun countByTenant(tenantId: Long): Int {
        return dsl.fetchCount(
            dsl.selectOne()
                .from(table)
                .where(t.TENANT_ID.eq(tenantId))
                .and(t.DELETED_AT.isNull)
        )
    }

    open fun countActiveNonBuiltinByTenant(tenantId: Long): Int {
        return dsl.fetchCount(
            dsl.selectOne()
                .from(table)
                .where(t.TENANT_ID.eq(tenantId))
                .and(t.DELETED_AT.isNull)
                .and(t.IS_BUILTIN.eq(false))
        )
    }

    /**
     * 展开角色集合至含全部存活祖先（RBAC1 权限继承）。
     *
     * loader 用 [findRolesByIdsForBinding]（本租户 + tenant_id=0 全局）——角色的父链
     * 在创建/更新时已校验可见性，这里按 id 加载即可；已删父自然断链（子角色保留自身权限）。
     */
    open fun findRolesWithAncestors(roles: List<RoleEntity>): List<RoleEntity> =
        net.uiam.authz.engine.rbac.RoleHierarchyExpander.expand(roles, ::findRolesByIdsForBinding)

    /**
     * 直系子角色数（角色删除前的占用检查）
     */
    open fun countDirectChildren(roleId: Long): Int {
        return dsl.fetchCount(
            dsl.selectFrom(table).where(
                t.PARENT_ROLE_ID.eq(roleId).and(t.DELETED_AT.isNull)
            )
        )
    }

    open fun mapRole(record: Record): RoleEntity {
        return RoleEntity(
            id = record.get(t.ID),
            uuid = record.get(t.UUID),
            tenantId = record.get(t.TENANT_ID),
            code = record.get(t.CODE),
            name = record.get(t.NAME),
            description = record.get(t.DESCRIPTION),
            type = record.get(t.TYPE) ?: RoleTypeEnum.CUSTOM.code,
            level = record.get(t.LEVEL) ?: 1,
            parentRoleId = record.get(t.PARENT_ROLE_ID),
            maxMembers = record.get(t.MAX_MEMBERS)?.toInt(),
            allPermissionsScope = record.get(t.ALL_PERMISSIONS_SCOPE),
            isBuiltin = record.get(t.IS_BUILTIN) ?: false,
            status = record.get(t.STATUS)?.toInt() ?: 1,
            deletedAt = record.get(t.DELETED_AT)?.let(::toOffsetDateTime),
            createdAt = record.get(t.CREATED_AT)?.let(::toOffsetDateTime),
            updatedAt = record.get(t.UPDATED_AT)?.let(::toOffsetDateTime)
        )
    }

    private fun toOffsetDateTime(value: LocalDateTime): OffsetDateTime {
        return value.atOffset(ZoneOffset.UTC)
    }

    private fun toLocalDateTime(dateTime: OffsetDateTime?): LocalDateTime? {
        return dateTime?.toLocalDateTime()
    }
}
