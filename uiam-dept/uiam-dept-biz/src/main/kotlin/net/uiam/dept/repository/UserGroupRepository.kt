package net.uiam.dept.repository

import org.jooq.Condition
import org.jooq.DSLContext
import org.jooq.Record
import org.jooq.SortField
import org.springframework.stereotype.Repository
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import tech.zhenbei.unilibs.jooq.extension.pageSelect
import net.uiam.db.tables.IdentityGroups
import net.uiam.dept.domain.entity.UserGroupEntity
import java.time.LocalDateTime

@Repository
open class UserGroupRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator
) {

    // 生成的类型安全表/字段（替代手写 DSL.field(DSL.name(...))）
    private val t = IdentityGroups.IDENTITY_GROUPS
    private val table = t
    private val allFields = t.fields()

    open fun insertGroup(entity: UserGroupEntity): Int {
        prepareGroupForInsert(entity)
        return dsl.insertInto(table)
            .set(t.ID, entity.id)
            .set(t.UUID, entity.uuid)
            .set(t.TENANT_ID, entity.tenantId)
            .set(t.SPACE_ID, entity.spaceId)
            .set(t.CODE, entity.code)
            .set(t.NAME, entity.name)
            .set(t.DESCRIPTION, entity.description)
            .set(t.TYPE, entity.type)
            .set(t.STATUS, entity.status)
            .set(t.DELETED_AT, entity.deletedAt)
            .set(t.CREATED_AT, entity.createdAt)
            .set(t.UPDATED_AT, entity.updatedAt)
            .execute()
    }

    open fun updateGroup(entity: UserGroupEntity): Int {
        return dsl.update(table)
            .set(t.TENANT_ID, entity.tenantId)
            .set(t.SPACE_ID, entity.spaceId)
            .set(t.CODE, entity.code)
            .set(t.NAME, entity.name)
            .set(t.DESCRIPTION, entity.description)
            .set(t.TYPE, entity.type)
            .set(t.STATUS, entity.status)
            .set(t.DELETED_AT, entity.deletedAt)
            .set(t.UPDATED_AT, entity.updatedAt)
            .where(t.ID.eq(entity.id))
            .execute()
    }

    open fun findGroupByUuid(uuid: String): UserGroupEntity? {
        return dsl.select(*allFields)
            .from(table)
            .where(t.UUID.eq(uuid))
            .and(t.DELETED_AT.isNull)
            .fetchOne(::mapGroup)
    }

    open fun findGroupById(id: Long): UserGroupEntity? {
        return dsl.select(*allFields)
            .from(table)
            .where(t.ID.eq(id))
            .fetchOne(::mapGroup)
    }

    open fun findGroupByCode(tenantId: Long, code: String): UserGroupEntity? {
        return dsl.select(*allFields)
            .from(table)
            .where(t.TENANT_ID.eq(tenantId))
            .and(t.CODE.eq(code))
            .and(t.DELETED_AT.isNull)
            .fetchOne(::mapGroup)
    }

    /**
     * 用户组列表（统一查询标准入口，顺手收口 pageSelect：count + limit/offset 样板下沉）。
     *
     * 基线谓词（tenant + 软删，space 可选）在仓储层强制追加，[extraCondition] 是
     * UserGroupRsqlFilterAdapter 编译产物（filter/q），二者 AND——租户/空间边界不可被查询语言覆盖。
     * 排序经 [SortField] 白名单映射传入，默认由调用方传 DEFAULT_SORT。
     */
    open fun pageGroupsByFilter(
        tenantId: Long,
        spaceId: Long?,
        extraCondition: Condition?,
        orderBy: Collection<SortField<*>>,
        pageNum: Long,
        pageSize: Long
    ): PageResult<UserGroupEntity> {
        var condition: Condition = t.TENANT_ID.eq(tenantId)
            .and(t.DELETED_AT.isNull)

        if (spaceId != null) {
            condition = condition.and(t.SPACE_ID.eq(spaceId))
        }
        extraCondition?.let { condition = condition.and(it) }

        return dsl.pageSelect(table, condition, orderBy, pageNum, pageSize, ::mapGroup, *allFields)
    }

    open fun countGroups(tenantId: Long, spaceId: Long?, status: Int? = null): Int {
        return countGroups(tenantId, spaceId, null, status)
    }

    open fun countGroups(
        tenantId: Long,
        spaceId: Long?,
        keyword: String?,
        status: Int? = null
    ): Int {
        var condition = buildGroupCondition(tenantId, spaceId, keyword)
        if (status != null) {
            condition = condition.and(t.STATUS.eq(status))
        }
        return dsl.fetchCount(
            dsl.selectOne()
                .from(table)
                .where(condition)
        )
    }

    private fun prepareGroupForInsert(entity: UserGroupEntity) {
        val now = LocalDateTime.now()
        if (entity.id == null) {
            entity.id = snowflakeIdGenerator.nextId()
        }
        if (entity.uuid.isNullOrBlank()) {
            entity.uuid = UuidUtils.generateV7()
        }
        if (entity.createdAt == null) {
            entity.createdAt = now
        }
        if (entity.updatedAt == null) {
            entity.updatedAt = entity.createdAt ?: now
        }
    }

    private fun mapGroup(record: Record): UserGroupEntity {
        return UserGroupEntity(
            id = record.get(t.ID),
            uuid = record.get(t.UUID),
            tenantId = record.get(t.TENANT_ID),
            spaceId = record.get(t.SPACE_ID),
            code = record.get(t.CODE),
            name = record.get(t.NAME),
            description = record.get(t.DESCRIPTION),
            type = record.get(t.TYPE),
            status = record.get(t.STATUS),
            deletedAt = record.get(t.DELETED_AT),
            createdAt = record.get(t.CREATED_AT),
            updatedAt = record.get(t.UPDATED_AT)
        )
    }

    private fun buildGroupCondition(tenantId: Long, spaceId: Long?, keyword: String?): Condition {
        var condition: Condition = t.TENANT_ID.eq(tenantId)
            .and(t.DELETED_AT.isNull)
        if (spaceId != null) {
            condition = condition.and(t.SPACE_ID.eq(spaceId))
        }
        if (!keyword.isNullOrBlank()) {
            condition = condition.and(
                t.NAME.like("%${keyword.trim()}%")
                    .or(t.CODE.like("%${keyword.trim()}%"))
            )
        }
        return condition
    }
}
