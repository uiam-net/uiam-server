package net.uiam.core.repository

import net.uiam.core.domain.entity.TenantEntity
import net.uiam.core.domain.enums.TenantStatusEnum
import tech.zhenbei.unilibs.rest.pagination.PageResult
import net.uiam.core.domain.query.TenantQuery
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import org.jooq.Condition
import org.jooq.DSLContext
import org.jooq.Record
import org.jooq.SortField
import org.springframework.stereotype.Repository
import tech.zhenbei.unilibs.jooq.extension.pageSelect
import net.uiam.db.tables.TenantTenants
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset

@Repository
open class TenantRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator
) {

    // 生成的类型安全表/字段（替代手写 DSL.field(DSL.name(...))）
    private val t = TenantTenants.TENANT_TENANTS
    private val table = t
    private val allFields = t.fields()

    // region Public methods

    open fun findTenantById(id: Long): TenantEntity? {
        return dsl.select(*allFields)
            .from(table)
            .where(t.ID.eq(id))
            .limit(1)
            .fetchOne(::mapTenant)
    }

    /**
     * expire_time 已过期但 status 仍为启用的租户 id（062 过期自动切断扫描用）。
     */
    open fun findExpiredActiveTenantIds(now: java.time.OffsetDateTime): List<Long> {
        return dsl.select(t.ID)
            .from(table)
            .where(t.STATUS.eq(1))
            .and(t.EXPIRE_TIME.isNotNull)
            .and(t.EXPIRE_TIME.lt(toLocalDateTime(now)))
            .and(t.DELETED_AT.isNull)
            .fetch(t.ID)
    }

    open fun findTenantByUuid(uuid: String): TenantEntity? {
        return dsl.select(*allFields)
            .from(table)
            .where(t.UUID.eq(uuid))
            .limit(1)
            .fetchOne(::mapTenant)
    }

    open fun findTenantByCode(code: String): TenantEntity? {
        return dsl.select(*allFields)
            .from(table)
            .where(t.CODE.eq(code))
            .limit(1)
            .fetchOne(::mapTenant)
    }

    open fun pageTenants(pageNum: Long, pageSize: Long, keyword: String?): PageResult<TenantEntity> {
        return pageTenants(buildTenantSearchCondition(keyword = keyword), pageNum, pageSize)
    }

    /**
     * 租户列表（统一查询标准入口）。
     *
     * tenant_tenants 是全局表——无租户谓词，基线仅软删；
     * [extraCondition] 为 TenantRsqlFilterAdapter 编译产物（filter/q），与基线 AND。
     */
    open fun pageTenantsByFilter(
        extraCondition: Condition?,
        orderBy: Collection<SortField<*>>,
        pageNum: Long,
        pageSize: Long
    ): PageResult<TenantEntity> {
        var condition: Condition = t.DELETED_AT.isNull
        extraCondition?.let { condition = condition.and(it) }
        return dsl.pageSelect(table, condition, orderBy, pageNum, pageSize, ::mapTenant, *allFields)
    }

    open fun searchTenants(query: TenantQuery): PageResult<TenantEntity> {
        return pageTenants(
            buildTenantSearchCondition(
                keyword = query.keyword,
                status = query.status?.let(::mapTenantStatus),
                isExpired = query.isExpired,
                expireAfter = query.expireAfter,
                expireBefore = query.expireBefore,
                createdAfter = query.createdAfter,
                createdBefore = query.createdBefore
            ),
            query.pageNum.toLong(),
            query.pageSize.toLong()
        )
    }

    open fun listTenantsByStatus(status: Int): List<TenantEntity> {
        return dsl.select(*allFields)
            .from(table)
            .where(t.DELETED_AT.isNull)
            .and(t.STATUS.eq(status.toShort()))
            .orderBy(t.NAME.asc(), t.CREATED_AT.desc())
            .fetch(::mapTenant)
    }

    /**
     * 除 [excludeId] 外的全部未删除租户（嵌入式单租户独占检查用）。
     *
     * [excludeId] = null 表示不排除任何行——嵌入租户尚未创建时，此刻库内任何租户都算外来租户。
     * 按内部 id 排除而非 code：改名 / 遗留 code 的行也必须计入外来租户。
     * tenant_tenants 是全局表——无租户谓词，基线仅软删（对齐 [pageTenantsByFilter]）。
     */
    open fun findTenantsExcluding(excludeId: Long?): List<TenantEntity> {
        var condition: Condition = t.DELETED_AT.isNull
        if (excludeId != null) {
            condition = condition.and(t.ID.ne(excludeId))
        }
        return dsl.select(*allFields)
            .from(table)
            .where(condition)
            .orderBy(t.ID.asc())
            .fetch(::mapTenant)
    }

    open fun countTenants(): Long {
        return countTenants(t.DELETED_AT.isNull)
    }

    open fun countTenantsByStatus(status: Int): Long {
        return countTenants(t.DELETED_AT.isNull.and(t.STATUS.eq(status.toShort())))
    }

    open fun countTenantsExpiringBetween(start: OffsetDateTime, end: OffsetDateTime): Long {
        return countTenants(
            t.DELETED_AT.isNull
                .and(t.EXPIRE_TIME.isNotNull)
                .and(t.EXPIRE_TIME.gt(toLocalDateTime(start)))
                .and(t.EXPIRE_TIME.le(toLocalDateTime(end)))
        )
    }

    open fun insertTenant(entity: TenantEntity): Int {
        prepareTenantForInsert(entity)
        return dsl.insertInto(table)
            .set(t.ID, entity.id)
            .set(t.UUID, entity.uuid)
            .set(t.CODE, entity.code)
            .set(t.NAME, entity.name)
            .set(t.STATUS, entity.status.toShort())
            .set(t.TYPE, entity.type)
            .set(t.EXPIRE_TIME, toLocalDateTime(entity.expireTime))
            .set(t.QUOTA_USERS, entity.quotaUsers)
            .set(t.QUOTA_SPACES, entity.quotaSpaces)
            .set(t.QUOTA_AGENTS, entity.quotaAgents)
            .set(t.DELETED_AT, toLocalDateTime(entity.deletedAt))
            .set(t.DELETED_BY, entity.deletedBy?.toLongOrNull())
            .set(t.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .set(t.CREATED_AT, toLocalDateTime(entity.createdAt))
            .execute()
    }

    open fun updateTenant(entity: TenantEntity): Int {
        return dsl.update(table)
            .set(t.UUID, entity.uuid)
            .set(t.CODE, entity.code)
            .set(t.NAME, entity.name)
            .set(t.STATUS, entity.status.toShort())
            .set(t.TYPE, entity.type)
            .set(t.EXPIRE_TIME, toLocalDateTime(entity.expireTime))
            .set(t.QUOTA_USERS, entity.quotaUsers)
            .set(t.QUOTA_SPACES, entity.quotaSpaces)
            .set(t.QUOTA_AGENTS, entity.quotaAgents)
            .set(t.DELETED_AT, toLocalDateTime(entity.deletedAt))
            .set(t.DELETED_BY, entity.deletedBy?.toLongOrNull())
            .set(t.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .set(t.CREATED_AT, toLocalDateTime(entity.createdAt))
            .where(t.ID.eq(entity.id))
            .execute()
    }

    open fun deleteTenantById(id: Long): Int {
        return dsl.deleteFrom(table)
            .where(t.ID.eq(id))
            .execute()
    }

    // endregion

    // region Private helpers

    private fun buildTenantSearchCondition(
        keyword: String? = null,
        status: Int? = null,
        isExpired: Boolean? = null,
        expireAfter: OffsetDateTime? = null,
        expireBefore: OffsetDateTime? = null,
        createdAfter: OffsetDateTime? = null,
        createdBefore: OffsetDateTime? = null
    ): Condition {
        var condition: Condition = t.DELETED_AT.isNull
        val keywordValue = keyword?.trim()
        if (!keywordValue.isNullOrBlank()) {
            val pattern = "%$keywordValue%"
            condition = condition.and(t.NAME.like(pattern).or(t.CODE.like(pattern)))
        }
        status?.let { condition = condition.and(t.STATUS.eq(it.toShort())) }
        isExpired?.let { expired ->
            val now = LocalDateTime.now()
            condition = if (expired) {
                condition.and(t.EXPIRE_TIME.isNotNull).and(t.EXPIRE_TIME.le(now))
            } else {
                condition.and(t.EXPIRE_TIME.isNull.or(t.EXPIRE_TIME.gt(now)))
            }
        }
        expireAfter?.let { condition = condition.and(t.EXPIRE_TIME.ge(toLocalDateTime(it))) }
        expireBefore?.let { condition = condition.and(t.EXPIRE_TIME.le(toLocalDateTime(it))) }
        createdAfter?.let { condition = condition.and(t.CREATED_AT.ge(toLocalDateTime(it))) }
        createdBefore?.let { condition = condition.and(t.CREATED_AT.le(toLocalDateTime(it))) }
        return condition
    }

    private fun pageTenants(condition: Condition, pageNum: Long, pageSize: Long): PageResult<TenantEntity> {
        return dsl.pageSelect(table, condition, t.CREATED_AT.desc(), pageNum, pageSize, ::mapTenant, *allFields)
    }

    private fun countTenants(condition: Condition): Long {
        return dsl.fetchCount(
            dsl.selectOne()
                .from(table)
                .where(condition)
        ).toLong()
    }

    private fun mapTenantStatus(status: TenantStatusEnum): Int? {
        return when (status) {
            TenantStatusEnum.ACTIVE -> 1
            TenantStatusEnum.SUSPENDED -> 0
            TenantStatusEnum.EXPIRED -> null
        }
    }

    private fun prepareTenantForInsert(entity: TenantEntity) {
        val now = OffsetDateTime.now()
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

    private fun mapTenant(record: Record): TenantEntity {
        return TenantEntity(
            id = record.get(t.ID),
            uuid = record.get(t.UUID),
            code = record.get(t.CODE),
            name = record.get(t.NAME),
            status = record.get(t.STATUS)?.toInt() ?: 1,
            type = record.get(t.TYPE),
            expireTime = record.get(t.EXPIRE_TIME)?.let(::toOffsetDateTime),
            quotaUsers = record.get(t.QUOTA_USERS) ?: -1,
            quotaSpaces = record.get(t.QUOTA_SPACES) ?: -1,
            quotaAgents = record.get(t.QUOTA_AGENTS) ?: -1,
            deletedAt = record.get(t.DELETED_AT)?.let(::toOffsetDateTime),
            deletedBy = record.get(t.DELETED_BY)?.toString(),
            updatedAt = record.get(t.UPDATED_AT)?.let(::toOffsetDateTime),
            createdAt = record.get(t.CREATED_AT)?.let(::toOffsetDateTime)
        )
    }

    private fun toOffsetDateTime(value: LocalDateTime): OffsetDateTime {
        return value.atOffset(ZoneOffset.UTC)
    }

    private fun toLocalDateTime(dateTime: OffsetDateTime?): LocalDateTime? {
        return dateTime?.toLocalDateTime()
    }

    // endregion
}
