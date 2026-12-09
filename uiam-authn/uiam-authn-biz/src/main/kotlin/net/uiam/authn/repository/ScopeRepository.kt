package net.uiam.authn.repository

import org.jooq.Condition
import org.jooq.DSLContext
import org.jooq.Record
import org.jooq.SortField
import org.springframework.stereotype.Repository
import net.uiam.authn.domain.entity.ScopeEntity
import net.uiam.db.tables.UiamScopes.UIAM_SCOPES
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import tech.zhenbei.unilibs.jooq.extension.pageSelect
import java.time.LocalDateTime
import java.time.OffsetDateTime

/**
 * Scope 目录仓储（integration-scenarios 038/054）。
 *
 * 可见性规则：当前租户 + 平台级预置（tenant_id=0）都可见；
 * 写操作（注册/更新/启停）只作用于当前租户自己的行，平台预置只读。
 *
 * @author UIAM Team
 */
@Repository
open class ScopeRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator
) {

    private val t = UIAM_SCOPES

    private val allFields = arrayOf(
        t.ID, t.UUID, t.TENANT_ID, t.CODE, t.NAME, t.DESCRIPTION,
        t.STATUS, t.CREATED_AT, t.UPDATED_AT
    )

    /** 租户可见范围（含平台预置） */
    private fun visibleByTenant(tenantId: Long) = t.TENANT_ID.`in`(tenantId, ScopeEntity.PLATFORM_TENANT_ID)

    open fun insert(entity: ScopeEntity): Int {
        prepareForInsert(entity)
        return dsl.insertInto(t)
            .set(t.ID, entity.id)
            .set(t.UUID, entity.uuid)
            .set(t.TENANT_ID, entity.tenantId)
            .set(t.CODE, entity.code)
            .set(t.NAME, entity.name)
            .set(t.DESCRIPTION, entity.description)
            .set(t.STATUS, entity.status.toShort())
            .set(t.CREATED_AT, toLocalDateTime(entity.createdAt))
            .set(t.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .execute()
    }

    open fun update(entity: ScopeEntity): Int {
        return dsl.update(t)
            .set(t.NAME, entity.name)
            .set(t.DESCRIPTION, entity.description)
            .set(t.STATUS, entity.status.toShort())
            .set(t.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .where(t.ID.eq(entity.id))
            .and(visibleByTenant(entity.tenantId))
            .execute()
    }

    open fun findByUuid(uuid: String, viewerTenantId: Long): ScopeEntity? {
        return dsl.select(*allFields)
            .from(t)
            .where(t.UUID.eq(uuid))
            .and(visibleByTenant(viewerTenantId))
            .limit(1)
            .fetchOne(::map)
    }

    /** 租户内（含平台预置）code 查重 */
    open fun findByCode(code: String, viewerTenantId: Long): ScopeEntity? {
        return dsl.select(*allFields)
            .from(t)
            .where(t.CODE.eq(code))
            .and(visibleByTenant(viewerTenantId))
            .limit(1)
            .fetchOne(::map)
    }

    /**
     * 批量校验目录引用：返回 scopes 中"目录内且启用"的条目集合。
     * 调用方（应用注册/更新）用 requested - enabled 得出未注册/停用清单。
     */
    open fun findEnabledCodes(codeList: Collection<String>, ownerTenantId: Long): Set<String> {
        if (codeList.isEmpty()) return emptySet()
        return dsl.select(t.CODE)
            .from(t)
            .where(t.CODE.`in`(codeList))
            .and(t.STATUS.eq(ScopeEntity.STATUS_ENABLED.toShort()))
            .and(visibleByTenant(ownerTenantId))
            .fetch(t.CODE)
            .filterNotNull()
            .toSet()
    }

    open fun pageByFilter(
        tenantId: Long,
        extraCondition: Condition?,
        orderBy: List<SortField<*>>,
        pageNum: Long,
        pageSize: Long
    ): PageResult<ScopeEntity> {
        var condition: Condition = visibleByTenant(tenantId)
        extraCondition?.let { condition = condition.and(it) }
        return dsl.pageSelect(t, condition, orderBy, pageNum, pageSize, ::map, *allFields)
    }

    private fun prepareForInsert(entity: ScopeEntity) {
        if (entity.id == null) {
            entity.id = snowflakeIdGenerator.nextId()
        }
        if (entity.uuid.isNullOrBlank()) {
            entity.uuid = UuidUtils.generateV7()
        }
    }

    private fun toLocalDateTime(value: OffsetDateTime?): LocalDateTime? = value?.toLocalDateTime()

    private fun map(record: Record): ScopeEntity {
        return ScopeEntity(
            id = record.get(t.ID),
            uuid = record.get(t.UUID),
            tenantId = record.get(t.TENANT_ID) ?: ScopeEntity.PLATFORM_TENANT_ID,
            code = record.get(t.CODE),
            name = record.get(t.NAME),
            description = record.get(t.DESCRIPTION),
            status = record.get(t.STATUS)?.toInt() ?: ScopeEntity.STATUS_ENABLED,
            createdAt = record.get(t.CREATED_AT)?.atOffset(OffsetDateTime.now().offset),
            updatedAt = record.get(t.UPDATED_AT)?.atOffset(OffsetDateTime.now().offset)
        )
    }
}
