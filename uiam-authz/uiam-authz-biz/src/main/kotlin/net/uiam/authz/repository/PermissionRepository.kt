package net.uiam.authz.repository

import org.jooq.Condition
import org.jooq.DSLContext
import org.jooq.Record
import org.jooq.SortField
import org.jooq.impl.DSL
import org.springframework.stereotype.Repository
import net.uiam.authz.domain.entity.PermissionEntity
import net.uiam.authz.domain.enums.SubjectTypeEnum
import net.uiam.core.context.runWithoutTenantFilter
import net.uiam.core.repository.andTenantIdIfScoped
import net.uiam.db.tables.AuthzPermissions
import net.uiam.db.tables.AuthzRolePermissions
import net.uiam.db.tables.AuthzSubjectRoles
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.jooq.extension.pageSelect
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset

/**
 * 权限数据访问层
 *
 * 为权限树、权限分配和租户权限管理提供基于 jOOQ 的数据访问。
 */
@Repository
open class PermissionRepository(
    private val dsl: DSLContext
) {

    // 生成的类型安全表/字段（替代手写 DSL.field(DSL.name(...))）
    private val t = AuthzPermissions.AUTHZ_PERMISSIONS
    private val table = t
    private val allFields = arrayOf(
        t.ID,
        t.UUID,
        t.TENANT_ID,
        t.SPACE_ID,
        t.CODE,
        t.NAME,
        t.TYPE,
        t.CATEGORY,
        t.PARENT_ID,
        t.PATH,
        t.METHOD,
        t.DESCRIPTION,
        t.SORT_ORDER,
        t.IS_SYSTEM,
        t.STATUS,
        t.DELETED_AT,
        t.DELETED_BY,
        t.UPDATED_BY,
        t.CREATED_AT,
        t.UPDATED_AT
    )

    // resource_type / action 列在实体 insert 时使用，但本类查询未 select；保留引用供未来扩展。
    private val resourceTypeField get() = t.RESOURCE_TYPE
    private val actionField get() = t.ACTION

    // Instance-level convenience accessors（保留外部消费者使用的 getter，委托给生成字段）
    val idField get() = t.ID
    val uuidField get() = t.UUID
    val tenantIdField get() = t.TENANT_ID
    val spaceIdField get() = t.SPACE_ID
    val codeField get() = t.CODE
    val nameField get() = t.NAME
    val descriptionField get() = t.DESCRIPTION
    val parentIdField get() = t.PARENT_ID
    val typeField get() = t.TYPE
    val categoryField get() = t.CATEGORY
    val pathField get() = t.PATH
    val methodField get() = t.METHOD
    val sortOrderField get() = t.SORT_ORDER
    val isSystemField get() = t.IS_SYSTEM
    val statusField get() = t.STATUS
    val deletedAtField get() = t.DELETED_AT
    val createdAtField get() = t.CREATED_AT
    val updatedAtField get() = t.UPDATED_AT

    open fun findById(id: Long): PermissionEntity? {
        return dsl.select(*allFields)
            .from(table)
            .where(t.ID.eq(id).andTenantIdIfScoped(t))
            .limit(1)
            .fetchOne(::mapPermission)
    }

    open fun findByIds(ids: List<Long>): List<PermissionEntity> {
        val normalized = ids.distinct()
        if (normalized.isEmpty()) {
            return emptyList()
        }

        return dsl.select(*allFields)
            .from(table)
            .where(t.ID.`in`(normalized).andTenantIdIfScoped(t))
            .and(t.DELETED_AT.isNull)
            .fetch(::mapPermission)
    }

    open fun findByUuids(uuids: List<String>): List<PermissionEntity> {
        val normalized = uuids.mapNotNull { it.trim().takeIf(String::isNotBlank) }.distinct()
        if (normalized.isEmpty()) {
            return emptyList()
        }

        return dsl.select(*allFields)
            .from(table)
            .where(t.UUID.`in`(normalized).andTenantIdIfScoped(t))
            .and(t.DELETED_AT.isNull)
            .fetch(::mapPermission)
    }

    open fun findByUuid(uuid: String, tenantId: Long? = null, spaceId: Long? = null): PermissionEntity? {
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
        if (spaceId != null) {
            conditions += t.SPACE_ID.eq(spaceId)
        }

        return dsl.select(*allFields)
            .from(table)
            .where(conditions.reduce(Condition::and))
            .limit(1)
            .fetchOne(::mapPermission)
    }

    open fun findByCode(tenantId: Long, code: String): PermissionEntity? {
        return dsl.select(*allFields)
            .from(table)
            .where(t.TENANT_ID.eq(tenantId))
            .and(t.CODE.eq(code))
            .and(t.DELETED_AT.isNull)
            .limit(1)
            .fetchOne(::mapPermission)
    }

    open fun findAllActive(): List<PermissionEntity> {
        // 跨租户：全局权限目录缓存加载
        return runWithoutTenantFilter {
            dsl.select(*allFields)
                .from(table)
                .where(t.DELETED_AT.isNull)
                .orderBy(t.SORT_ORDER.asc(), t.CREATED_AT.desc())
                .fetch(::mapPermission)
        }
    }

    open fun findAllByConditions(conditions: List<Condition>): List<PermissionEntity> {
        val where = conditions.fold(DSL.trueCondition(), Condition::and)
        return dsl.select(*allFields)
            .from(table)
            .where(where)
            .orderBy(t.SORT_ORDER.asc(), t.CREATED_AT.desc())
            .fetch(::mapPermission)
    }

    /**
     * 查询主体直接关联的权限（通过 role_permissions + subject_roles JOIN）。
     *
     * P1：参数名保留 `userId`（实为 membership id），但查询匹配 USER + MACHINE
     * 两种 subject_type，使服务账号（机器主体）的权限也能解析。原代码用字符串
     * 字面量 "USER"，加 MACHINE 枚举值时不会编译报错——已改为枚举集合。
     */
    open fun findByDirectUserId(userId: Long): List<PermissionEntity> {
        val rp = AuthzRolePermissions.AUTHZ_ROLE_PERMISSIONS
        val sr = AuthzSubjectRoles.AUTHZ_SUBJECT_ROLES

        return dsl.selectDistinct(*allFields)
            .from(table)
            .join(rp).on(rp.PERMISSION_ID.eq(t.ID))
            .join(sr).on(sr.ROLE_ID.eq(rp.ROLE_ID))
            .where(sr.USER_ID.eq(userId))
            .and(sr.SUBJECT_TYPE.`in`(SubjectTypeEnum.DIRECT_ROLE_SUBJECT_TYPES.map { it.name }))
            .and(sr.SOURCE_TYPE.eq("DIRECT"))
            .and(t.DELETED_AT.isNull.andTenantIdIfScoped(t))
            .and(t.STATUS.eq(1.toShort()))
            .orderBy(t.SORT_ORDER.asc())
            .fetch(::mapPermission)
    }

    open fun insert(entity: PermissionEntity, resourceType: String? = null, action: String? = null) {
        dsl.insertInto(table)
            .set(t.ID, entity.id)
            .set(t.UUID, entity.uuid)
            .set(t.TENANT_ID, entity.tenantId)
            .set(t.SPACE_ID, entity.spaceId)
            .set(t.CODE, entity.code)
            .set(t.NAME, entity.name)
            .set(t.DESCRIPTION, entity.description)
            .set(resourceTypeField, resourceType)
            .set(actionField, action)
            .set(t.TYPE, entity.type)
            .set(t.CATEGORY, entity.category)
            .set(t.PATH, entity.path)
            .set(t.METHOD, entity.method)
            .set(t.PARENT_ID, entity.parentId)
            .set(t.SORT_ORDER, entity.sortOrder)
            .set(t.IS_SYSTEM, entity.isSystem)
            .set(t.STATUS, entity.status.toShort())
            .set(t.CREATED_AT, toLocalDateTime(entity.createdAt))
            .set(t.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .execute()
    }

    open fun update(entity: PermissionEntity) {
        dsl.update(table)
            .set(t.NAME, entity.name)
            .set(t.DESCRIPTION, entity.description)
            .set(t.PARENT_ID, entity.parentId)
            .set(t.TYPE, entity.type)
            .set(t.CATEGORY, entity.category)
            .set(t.PATH, entity.path)
            .set(t.METHOD, entity.method)
            .set(t.SORT_ORDER, entity.sortOrder)
            .set(t.IS_SYSTEM, entity.isSystem)
            .set(t.STATUS, entity.status.toShort())
            .set(t.DELETED_AT, toLocalDateTime(entity.deletedAt))
            .set(t.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .where(t.ID.eq(entity.id).andTenantIdIfScoped(t))
            .execute()
    }

    open fun countChildren(parentId: Long): Int {
        return dsl.fetchCount(
            dsl.selectOne()
                .from(table)
                .where(t.PARENT_ID.eq(parentId).andTenantIdIfScoped(t))
                .and(t.DELETED_AT.isNull)
        )
    }

    /**
     * 描述缺失的自建权限（AI 生成目标集）：
     * tenant + space + 软删 + 非系统预置 + 启用 + description 为空；按 code 排序取前 limit 条。
     */
    open fun findMissingDescriptions(
        tenantId: Long,
        spaceId: Long,
        type: String?,
        limit: Int
    ): List<PermissionEntity> {
        val conditions = mutableListOf<Condition>(
            t.TENANT_ID.eq(tenantId),
            t.SPACE_ID.eq(spaceId),
            t.DELETED_AT.isNull,
            t.IS_SYSTEM.eq(false),
            t.STATUS.eq(1.toShort()),
            t.DESCRIPTION.isNull.or(t.DESCRIPTION.eq(""))
        )
        if (!type.isNullOrBlank()) {
            conditions += t.TYPE.eq(type)
        }
        return dsl.select(*allFields)
            .from(table)
            .where(conditions.reduce(Condition::and))
            .orderBy(t.CODE.asc())
            .limit(limit.coerceIn(1, 200))
            .fetch(::mapPermission)
    }

    /** 有描述的权限样例（AI few-shot 风格参照，同一空间） */
    open fun findDescriptionExamples(tenantId: Long, spaceId: Long, limit: Int): List<PermissionEntity> {
        return dsl.select(*allFields)
            .from(table)
            .where(
                t.TENANT_ID.eq(tenantId)
                    .and(t.SPACE_ID.eq(spaceId))
                    .and(t.DELETED_AT.isNull)
                    .and(t.DESCRIPTION.isNotNull)
                    .and(t.DESCRIPTION.ne(""))
            )
            .orderBy(t.UPDATED_AT.desc())
            .limit(limit)
            .fetch(::mapPermission)
    }

    /**
     * 空间权限列表（统一查询标准入口，/admv1/spaces/permissions）。
     *
     * 基线谓词（tenant + space 路径上下文 + 软删）在仓储层强制追加，
     * [extraCondition] 是 PermissionRsqlFilterAdapter 编译产物（filter/q），二者 AND——
     * 空间边界不可被查询语言覆盖。排序经 [SortField] 白名单映射传入，
     * 默认由调用方传 DEFAULT_SORT。
     */
    open fun pagePermissionsBySpaceFilter(
        tenantId: Long,
        spaceId: Long,
        extraCondition: Condition?,
        orderBy: Collection<SortField<*>>,
        pageNum: Long,
        pageSize: Long
    ): PageResult<PermissionEntity> {
        var condition: Condition = t.TENANT_ID.eq(tenantId)
            .and(t.SPACE_ID.eq(spaceId))
            .and(t.DELETED_AT.isNull)
        extraCondition?.let { condition = condition.and(it) }
        return dsl.pageSelect(table, condition, orderBy, pageNum, pageSize, ::mapPermission, *allFields)
    }

    open fun mapPermission(record: Record): PermissionEntity {
        return PermissionEntity(
            id = record.get(t.ID),
            uuid = record.get(t.UUID),
            tenantId = record.get(t.TENANT_ID),
            spaceId = record.get(t.SPACE_ID),
            code = record.get(t.CODE),
            name = record.get(t.NAME),
            type = record.get(t.TYPE),
            category = record.get(t.CATEGORY),
            parentId = record.get(t.PARENT_ID),
            path = record.get(t.PATH),
            method = record.get(t.METHOD),
            description = record.get(t.DESCRIPTION),
            sortOrder = record.get(t.SORT_ORDER) ?: 0,
            status = record.get(t.STATUS)?.toInt() ?: 1,
            isSystem = record.get(t.IS_SYSTEM) ?: false,
            deletedAt = record.get(t.DELETED_AT)?.let(::toOffsetDateTime),
            deletedBy = record.get(t.DELETED_BY)?.toString(),
            updatedBy = record.get(t.UPDATED_BY),
            createdAt = record.get(t.CREATED_AT)?.let(::toOffsetDateTime),
            updatedAt = record.get(t.UPDATED_AT)?.let(::toOffsetDateTime)
        )
    }

    private fun toOffsetDateTime(value: LocalDateTime): OffsetDateTime {
        return value.atOffset(ZoneOffset.UTC)
    }

    private fun toLocalDateTime(value: OffsetDateTime?): LocalDateTime? {
        return value?.toLocalDateTime()
    }
}
