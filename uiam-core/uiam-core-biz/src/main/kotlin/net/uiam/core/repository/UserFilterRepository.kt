package net.uiam.core.repository

import org.jooq.Condition
import org.jooq.DSLContext
import org.jooq.Record
import org.jooq.SortField
import org.springframework.stereotype.Repository
import net.uiam.core.domain.entity.UserFilterEntity
import net.uiam.db.tables.IdentityUserFilters
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import tech.zhenbei.unilibs.jooq.extension.pageSelect
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset

/**
 * 用户筛选器仓储（identity_user_filters，Task 15）。
 *
 * 模板同 [AttributeRepository]：set-based insert/update、prepareForInsert 回填
 * snowflake id + UUIDv7 + 时间戳、手写 Record -> Entity 映射。
 *
 * 隔离约定（比普通仓储多一层 owner 谓词）：
 * - 读路径（findByUuid/pageByOwner）：显式 `tenant_id = ? and space_id = ? and
 *   owner_user_id = ? and deleted_at is null` 基线——改他人 filter 直接查不到，
 *   由上层统一映射 USER_FILTER_NOT_FOUND（不泄露存在性）；
 * - 写路径（update/softDelete）：id 之外恒带 `owner_user_id = ?` 守卫 + `andTenantIdIfScoped` 兜底；
 * - 所有查询恒带 `deleted_at is null`（只读活行），软删只 UPDATE deleted_at。
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
@Repository
open class UserFilterRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator
) {

    private val t = IdentityUserFilters.IDENTITY_USER_FILTERS

    private val table = t
    private val allFields = t.fields()

    // ================================ Queries ================================

    /**
     * 按 uuid 取会话用户自己的活筛选（tenant/space/owner 三重隔离）。
     */
    open fun findByUuid(tenantId: Long, spaceId: Long, ownerUserId: Long, uuid: String): UserFilterEntity? {
        return dsl.select(*allFields)
            .from(table)
            .where(ownerBaseline(tenantId, spaceId, ownerUserId))
            .and(t.UUID.eq(uuid))
            .limit(1)
            .fetchOne(::mapFilter)
    }

    /**
     * 会话用户的筛选分页（统一查询标准入口），默认 created_at desc（最新保存在前）。
     *
     * 基线谓词（tenant + space + owner + 软删）在仓储层强制追加，[extraCondition] 是
     * UserFilterRsqlFilterAdapter 编译产物（filter/q），二者 AND——owner 隔离不可被查询语言覆盖。
     * 排序经 [SortField] 白名单映射传入，默认由调用方传 DEFAULT_SORT。
     */
    open fun pageByOwnerFilter(
        tenantId: Long,
        spaceId: Long,
        ownerUserId: Long,
        extraCondition: Condition?,
        orderBy: Collection<SortField<*>>,
        pageNum: Long,
        pageSize: Long
    ): PageResult<UserFilterEntity> {
        var condition: Condition = ownerBaseline(tenantId, spaceId, ownerUserId)
        extraCondition?.let { condition = condition.and(it) }
        return dsl.pageSelect(
            table,
            condition,
            orderBy,
            pageNum,
            pageSize,
            ::mapFilter,
            *allFields
        )
    }

    // ================================ Mutations ================================

    open fun insert(entity: UserFilterEntity): Int {
        prepareForInsert(entity)
        return dsl.insertInto(table)
            .set(t.ID, entity.id)
            .set(t.UUID, entity.uuid)
            .set(t.TENANT_ID, entity.tenantId)
            .set(t.SPACE_ID, entity.spaceId)
            .set(t.OWNER_USER_ID, entity.ownerUserId)
            .set(t.NAME, entity.name)
            .set(t.FILTER_JSON, entity.filterJson)
            .set(t.CREATED_BY, entity.createdBy)
            .set(t.UPDATED_BY, entity.updatedBy)
            .set(t.DELETED_BY, entity.deletedBy)
            .set(t.DELETED_AT, toLocalDateTime(entity.deletedAt))
            .set(t.CREATED_AT, toLocalDateTime(entity.createdAt))
            .set(t.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .execute()
    }

    /**
     * set-based 全量更新：where 除 id 外恒带 owner_user_id 守卫（PATCH 不可转让 owner）。
     */
    open fun update(entity: UserFilterEntity): Int {
        return dsl.update(table)
            .set(t.UUID, entity.uuid)
            .set(t.TENANT_ID, entity.tenantId)
            .set(t.SPACE_ID, entity.spaceId)
            .set(t.OWNER_USER_ID, entity.ownerUserId)
            .set(t.NAME, entity.name)
            .set(t.FILTER_JSON, entity.filterJson)
            .set(t.CREATED_BY, entity.createdBy)
            .set(t.UPDATED_BY, entity.updatedBy)
            .set(t.DELETED_BY, entity.deletedBy)
            .set(t.DELETED_AT, toLocalDateTime(entity.deletedAt))
            .set(t.CREATED_AT, toLocalDateTime(entity.createdAt))
            .set(t.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .where(
                t.ID.eq(entity.id)
                    .and(t.OWNER_USER_ID.eq(entity.ownerUserId))
                    .andTenantIdIfScoped(t)
            )
            .execute()
    }

    /**
     * 幂等软删：只触碰本人未删行（id + owner 守卫），返回受影响行数。
     */
    open fun softDelete(id: Long, ownerUserId: Long, deletedBy: Long?): Int {
        return dsl.update(table)
            .set(t.DELETED_AT, toLocalDateTime(OffsetDateTime.now()))
            .set(t.DELETED_BY, deletedBy)
            .where(
                t.ID.eq(id)
                    .and(t.OWNER_USER_ID.eq(ownerUserId))
                    .and(t.DELETED_AT.isNull)
                    .andTenantIdIfScoped(t)
            )
            .execute()
    }

    // ================================ Private Helpers ================================

    /**
     * 显式 tenant/space/owner 参数查询的条件基线：tenant_id + space_id + owner_user_id + 活行。
     */
    private fun ownerBaseline(tenantId: Long, spaceId: Long, ownerUserId: Long): Condition {
        return t.TENANT_ID.eq(tenantId)
            .and(t.SPACE_ID.eq(spaceId))
            .and(t.OWNER_USER_ID.eq(ownerUserId))
            .and(t.DELETED_AT.isNull)
    }

    private fun prepareForInsert(entity: UserFilterEntity) {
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

    private fun mapFilter(record: Record): UserFilterEntity {
        return UserFilterEntity(
            id = record.get(t.ID),
            uuid = record.get(t.UUID),
            tenantId = record.get(t.TENANT_ID),
            spaceId = record.get(t.SPACE_ID),
            ownerUserId = record.get(t.OWNER_USER_ID),
            name = record.get(t.NAME),
            filterJson = record.get(t.FILTER_JSON),
            createdBy = record.get(t.CREATED_BY),
            updatedBy = record.get(t.UPDATED_BY),
            deletedBy = record.get(t.DELETED_BY),
            createdAt = record.get(t.CREATED_AT)?.let(::toOffsetDateTime),
            updatedAt = record.get(t.UPDATED_AT)?.let(::toOffsetDateTime),
            deletedAt = record.get(t.DELETED_AT)?.let(::toOffsetDateTime)
        )
    }

    private fun toOffsetDateTime(value: LocalDateTime): OffsetDateTime {
        return value.atOffset(ZoneOffset.UTC)
    }

    private fun toLocalDateTime(dateTime: OffsetDateTime?): LocalDateTime? {
        return dateTime?.toLocalDateTime()
    }
}
