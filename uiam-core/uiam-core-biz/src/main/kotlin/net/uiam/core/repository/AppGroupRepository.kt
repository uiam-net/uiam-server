package net.uiam.core.repository

import net.uiam.core.domain.entity.AppGroupEntity
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import org.jooq.Condition
import org.jooq.DSLContext
import org.jooq.Record
import org.jooq.SortField
import org.springframework.stereotype.Repository
import tech.zhenbei.unilibs.jooq.extension.pageSelect
import net.uiam.db.tables.ApplicationAppGroups
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset

@Repository
open class AppGroupRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator,
) {

    // 生成的类型安全表/字段（替代手写 DSL.field(DSL.name(...))）
    private val t = ApplicationAppGroups.APPLICATION_APP_GROUPS
    private val table = t
    private val allFields = t.fields()

    open fun findByUuid(uuid: String): AppGroupEntity? =
        dsl.select(*allFields).from(table).where(t.UUID.eq(uuid).andTenantIdIfScoped(t).and(t.DELETED_AT.isNull)).limit(1).fetchOne(::map)

    /**
     * 按 id 查询单个分组（未软删）。
     */
    open fun findById(id: Long): AppGroupEntity? =
        dsl.select(*allFields).from(table).where(t.ID.eq(id).andTenantIdIfScoped(t).and(t.DELETED_AT.isNull)).limit(1).fetchOne(::map)

    /**
     * 列出租户下所有未软删的分组。
     *
     * 用户端应用分组面板（`/v1/user/app-groups`）用其解析可见应用所属分组的名称/编码，
     * 不分页（分组数量有限）。
     */
    open fun listByTenant(tenantId: Long): List<AppGroupEntity> {
        val cond: Condition = t.DELETED_AT.isNull.and(t.TENANT_ID.eq(tenantId))
        return dsl.select(*allFields).from(table).where(cond).orderBy(t.CREATED_AT.desc()).fetch(::map)
    }

    /**
     * 应用分组列表（统一查询标准入口）。
     *
     * 基线谓词（tenant + 软删）在仓储层强制追加，[extraCondition] 是
     * AppGroupRsqlFilterAdapter 编译产物（filter/q），二者 AND——租户边界不可被查询语言覆盖。
     * 排序经 [SortField] 白名单映射传入，默认由调用方传 DEFAULT_SORT。
     */
    open fun pageAppGroupsByFilter(
        tenantId: Long,
        extraCondition: Condition?,
        orderBy: Collection<SortField<*>>,
        pageNum: Long,
        pageSize: Long
    ): PageResult<AppGroupEntity> {
        var condition: Condition = t.DELETED_AT.isNull.and(t.TENANT_ID.eq(tenantId))
        extraCondition?.let { condition = condition.and(it) }
        return dsl.pageSelect(table, condition, orderBy, pageNum, pageSize, ::map, *allFields)
    }

    open fun insert(e: AppGroupEntity): Int {
        val now = OffsetDateTime.now()
        if (e.id == null) e.id = snowflakeIdGenerator.nextId()
        if (e.uuid.isNullOrBlank()) e.uuid = UuidUtils.generateV7()
        if (e.createdAt == null) e.createdAt = now
        if (e.updatedAt == null) e.updatedAt = now
        return dsl.insertInto(table)
            .set(t.ID, e.id).set(t.UUID, e.uuid).set(t.TENANT_ID, e.tenantId)
            .set(t.NAME, e.name).set(t.CODE, e.code).set(t.DESCRIPTION, e.description)
            .set(t.STATUS, e.status.toShort()).set(t.CREATED_BY, e.createdBy).set(t.UPDATED_BY, e.updatedBy)
            .set(t.CREATED_AT, toLocalDateTime(e.createdAt)).set(t.UPDATED_AT, toLocalDateTime(e.updatedAt))
            .execute()
    }

    open fun update(e: AppGroupEntity): Int =
        dsl.update(table)
            .set(t.NAME, e.name).set(t.CODE, e.code).set(t.DESCRIPTION, e.description)
            .set(t.STATUS, e.status.toShort()).set(t.UPDATED_BY, e.updatedBy).set(t.UPDATED_AT, toLocalDateTime(OffsetDateTime.now()))
            .where(t.ID.eq(e.id).andTenantIdIfScoped(t).and(t.DELETED_AT.isNull))
            .execute()

    open fun softDelete(id: Long, deletedBy: Long?): Int =
        dsl.update(table)
            .set(t.DELETED_AT, toLocalDateTime(OffsetDateTime.now())).set(t.DELETED_BY, deletedBy)
            .where(t.ID.eq(id).andTenantIdIfScoped(t).and(t.DELETED_AT.isNull))
            .execute()

    private fun map(r: Record) = AppGroupEntity(
        id = r.get(t.ID), uuid = r.get(t.UUID), tenantId = r.get(t.TENANT_ID),
        name = r.get(t.NAME), code = r.get(t.CODE), description = r.get(t.DESCRIPTION),
        status = r.get(t.STATUS)?.toInt() ?: 1,
        createdBy = r.get(t.CREATED_BY), updatedBy = r.get(t.UPDATED_BY), deletedBy = r.get(t.DELETED_BY),
        createdAt = r.get(t.CREATED_AT)?.let(::toOffsetDateTime), updatedAt = r.get(t.UPDATED_AT)?.let(::toOffsetDateTime), deletedAt = r.get(t.DELETED_AT)?.let(::toOffsetDateTime),
    )

    private fun toOffsetDateTime(value: LocalDateTime): OffsetDateTime {
        return value.atOffset(ZoneOffset.UTC)
    }

    private fun toLocalDateTime(dateTime: OffsetDateTime?): LocalDateTime? {
        return dateTime?.toLocalDateTime()
    }
}
