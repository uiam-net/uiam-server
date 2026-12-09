package net.uiam.metadata.attribute.repository

import org.jooq.Condition
import org.jooq.DSLContext
import org.jooq.Record
import org.springframework.stereotype.Repository
import net.uiam.metadata.attribute.domain.entity.AttributeEntity
import net.uiam.metadata.attribute.domain.entity.AttributeOptionEntity
import net.uiam.db.tables.MetadataAttributeOptions
import net.uiam.db.tables.MetadataAttributes
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import tech.zhenbei.unilibs.jooq.extension.pageSelect
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset

/**
 * 扩展属性仓储（identity_custom_fields + identity_custom_field_options）。
 *
 * 模板同 [MembershipRepository]：set-based insert/update、prepareForInsert 回填
 * snowflake id + UUIDv7 + 时间戳、手写 Record -> Entity 映射（LocalDateTime <-> OffsetDateTime）。
 *
 * 隔离约定：
 * - 带 tenantId/spaceId 参数的查询：显式 `tenant_id = ? and space_id = ? and deleted_at is null` 基线
 * - 不带参数的 by-id/by-uuid 查询：`andTenantScoped` 兜底（上下文缺失时由 VisitListener 把关）
 * - 所有查询恒带 `deleted_at is null`（只读活行）
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
@Repository
open class AttributeRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator
) {

    private val t = MetadataAttributes.METADATA_ATTRIBUTES
    private val o = MetadataAttributeOptions.METADATA_ATTRIBUTE_OPTIONS

    private val table = t
    private val allFields = t.fields()
    private val allOptionFields = o.fields()

    // ================================ Field Queries ================================

    open fun findById(id: Long): AttributeEntity? {
        return dsl.select(*allFields)
            .from(table)
            .where(t.ID.eq(id).andTenantScoped(t))
            .and(t.DELETED_AT.isNull)
            .limit(1)
            .fetchOne(::mapField)
    }

    open fun findByUuid(uuid: String): AttributeEntity? {
        return dsl.select(*allFields)
            .from(table)
            .where(t.UUID.eq(uuid).andTenantScoped(t))
            .and(t.DELETED_AT.isNull)
            .limit(1)
            .fetchOne(::mapField)
    }

    /**
     * 应用层唯一性读路径（创建/改名前检查 field_key 是否已占用，空间内唯一）。
     */
    open fun findByFieldKey(tenantId: Long, spaceId: Long, fieldKey: String): AttributeEntity? {
        return dsl.select(*allFields)
            .from(table)
            .where(fieldBaseline(tenantId, spaceId))
            .and(t.FIELD_KEY.eq(fieldKey))
            .limit(1)
            .fetchOne(::mapField)
    }

    /**
     * 空间内活字段列表，sort_order asc。
     */
    open fun listBySpace(tenantId: Long, spaceId: Long, category: String? = null): List<AttributeEntity> {
        var condition = fieldBaseline(tenantId, spaceId)
        category?.takeIf { it.isNotBlank() }?.let { condition = condition.and(t.CATEGORY.eq(it)) }

        return dsl.select(*allFields)
            .from(table)
            .where(condition)
            .orderBy(t.SORT_ORDER.asc())
            .fetch(::mapField)
    }

    open fun page(
        tenantId: Long,
        spaceId: Long,
        keyword: String?,
        category: String?,
        pageNum: Long,
        pageSize: Long
    ): PageResult<AttributeEntity> {
        var condition = fieldBaseline(tenantId, spaceId)

        val keywordValue = keyword?.trim()
        if (!keywordValue.isNullOrBlank()) {
            val pattern = "%$keywordValue%"
            condition = condition.and(
                t.FIELD_KEY.like(pattern)
                    .or(t.DISPLAY_NAME.like(pattern))
            )
        }
        category?.takeIf { it.isNotBlank() }?.let { condition = condition.and(t.CATEGORY.eq(it)) }

        return dsl.pageSelect(table, condition, t.SORT_ORDER.asc(), pageNum, pageSize, ::mapField, *allFields)
    }

    /**
     * 按基线 + RSQL 附加条件分页（统一查询标准）。
     *
     * 基线谓词只在仓储层（[fieldBaseline]：tenant + space + 软删）；
     * [extraCondition] 来自 [net.uiam.metadata.attribute.search.AttributeRsqlFilterAdapter]。
     */
    open fun pageByFilter(
        tenantId: Long,
        spaceId: Long,
        extraCondition: Condition?,
        orderBy: List<org.jooq.SortField<*>>,
        pageNum: Long,
        pageSize: Long
    ): PageResult<AttributeEntity> {
        var condition = fieldBaseline(tenantId, spaceId)
        extraCondition?.let { condition = condition.and(it) }
        return dsl.pageSelect(table, condition, orderBy, pageNum, pageSize, ::mapField, *allFields)
    }

    // ================================ Field Mutations ================================

    open fun insert(entity: AttributeEntity): Int {
        prepareFieldForInsert(entity)
        return dsl.insertInto(table)
            .set(t.ID, entity.id)
            .set(t.UUID, entity.uuid)
            .set(t.TENANT_ID, entity.tenantId)
            .set(t.SPACE_ID, entity.spaceId)
            .set(t.FIELD_KEY, entity.fieldKey)
            .set(t.DISPLAY_NAME, entity.displayName)
            .set(t.CATEGORY, entity.category)
            .set(t.VALUE_TYPE, entity.valueType)
            .set(t.REQUIRED, entity.required)
            .set(t.FILTERABLE, entity.filterable)
            .set(t.LIST_VISIBLE, entity.listVisible)
            .set(t.SOURCE, entity.source)
            .set(t.OBJECT_TYPE, entity.objectType)
            .set(t.SORT_ORDER, entity.sortOrder)
            .set(t.METADATA_JSON, entity.metadataJson)
            .set(t.CREATED_BY, entity.createdBy)
            .set(t.UPDATED_BY, entity.updatedBy)
            .set(t.DELETED_BY, entity.deletedBy)
            .set(t.DELETED_AT, toLocalDateTime(entity.deletedAt))
            .set(t.CREATED_AT, toLocalDateTime(entity.createdAt))
            .set(t.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .execute()
    }

    open fun update(entity: AttributeEntity): Int {
        return dsl.update(table)
            .set(t.UUID, entity.uuid)
            .set(t.TENANT_ID, entity.tenantId)
            .set(t.SPACE_ID, entity.spaceId)
            .set(t.FIELD_KEY, entity.fieldKey)
            .set(t.DISPLAY_NAME, entity.displayName)
            .set(t.CATEGORY, entity.category)
            .set(t.VALUE_TYPE, entity.valueType)
            .set(t.REQUIRED, entity.required)
            .set(t.FILTERABLE, entity.filterable)
            .set(t.LIST_VISIBLE, entity.listVisible)
            .set(t.SOURCE, entity.source)
            .set(t.OBJECT_TYPE, entity.objectType)
            .set(t.SORT_ORDER, entity.sortOrder)
            .set(t.METADATA_JSON, entity.metadataJson)
            .set(t.CREATED_BY, entity.createdBy)
            .set(t.UPDATED_BY, entity.updatedBy)
            .set(t.DELETED_BY, entity.deletedBy)
            .set(t.DELETED_AT, toLocalDateTime(entity.deletedAt))
            .set(t.CREATED_AT, toLocalDateTime(entity.createdAt))
            .set(t.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .where(t.ID.eq(entity.id).andTenantIdIfScoped(t))
            .execute()
    }

    /**
     * 幂等软删：只触碰未删行，返回受影响行数。
     */
    open fun softDelete(id: Long, deletedBy: Long?): Int {
        return dsl.update(table)
            .set(t.DELETED_AT, toLocalDateTime(OffsetDateTime.now()))
            .set(t.DELETED_BY, deletedBy)
            .where(t.ID.eq(id).and(t.DELETED_AT.isNull).andTenantIdIfScoped(t))
            .execute()
    }

    /**
     * 批量更新排序：逐条 `update ... set sort_order = ?, updated_at = ? where id = ?`，返回累计受影响行数。
     */
    open fun updateSortOrders(ordersById: Map<Long, Int>): Int {
        if (ordersById.isEmpty()) return 0
        val now = OffsetDateTime.now()
        var total = 0
        for ((id, sortOrder) in ordersById) {
            total += dsl.update(table)
                .set(t.SORT_ORDER, sortOrder)
                .set(t.UPDATED_AT, toLocalDateTime(now))
                .where(t.ID.eq(id).andTenantIdIfScoped(t))
                .execute()
        }
        return total
    }

    // ================================ Option Queries ================================

    open fun findOptionById(id: Long): AttributeOptionEntity? {
        return dsl.select(*allOptionFields)
            .from(o)
            .where(o.ID.eq(id).andTenantScoped(o))
            .and(o.DELETED_AT.isNull)
            .limit(1)
            .fetchOne(::mapOption)
    }

    open fun findOptionByUuid(uuid: String): AttributeOptionEntity? {
        return dsl.select(*allOptionFields)
            .from(o)
            .where(o.UUID.eq(uuid).andTenantScoped(o))
            .and(o.DELETED_AT.isNull)
            .limit(1)
            .fetchOne(::mapOption)
    }

    /**
     * 单字段选项列表（活行，sort_order asc）。
     */
    open fun listOptionsByFieldId(fieldId: Long): List<AttributeOptionEntity> {
        return dsl.select(*allOptionFields)
            .from(o)
            .where(o.FIELD_ID.eq(fieldId).andTenantScoped(o))
            .and(o.DELETED_AT.isNull)
            .orderBy(o.SORT_ORDER.asc())
            .fetch(::mapOption)
    }

    /**
     * 批量字段选项并按 fieldId 分组（供列表页一次取回多字段选项）。
     */
    open fun listOptionsByFieldIds(fieldIds: Collection<Long>): Map<Long, List<AttributeOptionEntity>> {
        if (fieldIds.isEmpty()) return emptyMap()
        return dsl.select(*allOptionFields)
            .from(o)
            .where(o.FIELD_ID.`in`(fieldIds).andTenantScoped(o))
            .and(o.DELETED_AT.isNull)
            .orderBy(o.SORT_ORDER.asc())
            .fetch(::mapOption)
            .groupBy { it.fieldId ?: 0L }
    }

    // ================================ Option Mutations ================================

    open fun insertOption(entity: AttributeOptionEntity): Int {
        prepareOptionForInsert(entity)
        return dsl.insertInto(o)
            .set(o.ID, entity.id)
            .set(o.UUID, entity.uuid)
            .set(o.TENANT_ID, entity.tenantId)
            .set(o.SPACE_ID, entity.spaceId)
            .set(o.FIELD_ID, entity.fieldId)
            .set(o.OPTION_LABEL, entity.optionLabel)
            .set(o.OPTION_VALUE, entity.optionValue)
            .set(o.OPTION_COLOR, entity.optionColor)
            .set(o.SORT_ORDER, entity.sortOrder)
            .set(o.CREATED_BY, entity.createdBy)
            .set(o.UPDATED_BY, entity.updatedBy)
            .set(o.DELETED_BY, entity.deletedBy)
            .set(o.DELETED_AT, toLocalDateTime(entity.deletedAt))
            .set(o.CREATED_AT, toLocalDateTime(entity.createdAt))
            .set(o.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .execute()
    }

    open fun updateOption(entity: AttributeOptionEntity): Int {
        return dsl.update(o)
            .set(o.UUID, entity.uuid)
            .set(o.TENANT_ID, entity.tenantId)
            .set(o.SPACE_ID, entity.spaceId)
            .set(o.FIELD_ID, entity.fieldId)
            .set(o.OPTION_LABEL, entity.optionLabel)
            .set(o.OPTION_VALUE, entity.optionValue)
            .set(o.OPTION_COLOR, entity.optionColor)
            .set(o.SORT_ORDER, entity.sortOrder)
            .set(o.CREATED_BY, entity.createdBy)
            .set(o.UPDATED_BY, entity.updatedBy)
            .set(o.DELETED_BY, entity.deletedBy)
            .set(o.DELETED_AT, toLocalDateTime(entity.deletedAt))
            .set(o.CREATED_AT, toLocalDateTime(entity.createdAt))
            .set(o.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .where(o.ID.eq(entity.id).andTenantIdIfScoped(o))
            .execute()
    }

    /**
     * 幂等软删选项：只触碰未删行，返回受影响行数。
     */
    open fun softDeleteOption(id: Long, deletedBy: Long?): Int {
        return dsl.update(o)
            .set(o.DELETED_AT, toLocalDateTime(OffsetDateTime.now()))
            .set(o.DELETED_BY, deletedBy)
            .where(o.ID.eq(id).and(o.DELETED_AT.isNull).andTenantIdIfScoped(o))
            .execute()
    }

    // ================================ Private Helpers ================================

    /**
     * 显式 tenant/space 参数查询的条件基线：tenant_id + space_id + 活行。
     */
    private fun fieldBaseline(tenantId: Long, spaceId: Long): Condition {
        return t.TENANT_ID.eq(tenantId)
            .and(t.SPACE_ID.eq(spaceId))
            .and(t.DELETED_AT.isNull)
    }

    private fun prepareFieldForInsert(entity: AttributeEntity) {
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

    private fun prepareOptionForInsert(entity: AttributeOptionEntity) {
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

    private fun mapField(record: Record): AttributeEntity {
        return AttributeEntity(
            id = record.get(t.ID),
            uuid = record.get(t.UUID),
            tenantId = record.get(t.TENANT_ID),
            spaceId = record.get(t.SPACE_ID),
            fieldKey = record.get(t.FIELD_KEY),
            displayName = record.get(t.DISPLAY_NAME),
            category = record.get(t.CATEGORY),
            valueType = record.get(t.VALUE_TYPE),
            required = record.get(t.REQUIRED) ?: false,
            filterable = record.get(t.FILTERABLE) ?: false,
            listVisible = record.get(t.LIST_VISIBLE) ?: false,
            source = record.get(t.SOURCE),
            objectType = record.get(t.OBJECT_TYPE) ?: "USER",
            sortOrder = record.get(t.SORT_ORDER) ?: 0,
            metadataJson = record.get(t.METADATA_JSON),
            createdBy = record.get(t.CREATED_BY),
            updatedBy = record.get(t.UPDATED_BY),
            deletedBy = record.get(t.DELETED_BY),
            createdAt = record.get(t.CREATED_AT)?.let(::toOffsetDateTime),
            updatedAt = record.get(t.UPDATED_AT)?.let(::toOffsetDateTime),
            deletedAt = record.get(t.DELETED_AT)?.let(::toOffsetDateTime)
        )
    }

    private fun mapOption(record: Record): AttributeOptionEntity {
        return AttributeOptionEntity(
            id = record.get(o.ID),
            uuid = record.get(o.UUID),
            tenantId = record.get(o.TENANT_ID),
            spaceId = record.get(o.SPACE_ID),
            fieldId = record.get(o.FIELD_ID),
            optionLabel = record.get(o.OPTION_LABEL),
            optionValue = record.get(o.OPTION_VALUE),
            optionColor = record.get(o.OPTION_COLOR),
            sortOrder = record.get(o.SORT_ORDER) ?: 0,
            createdBy = record.get(o.CREATED_BY),
            updatedBy = record.get(o.UPDATED_BY),
            deletedBy = record.get(o.DELETED_BY),
            createdAt = record.get(o.CREATED_AT)?.let(::toOffsetDateTime),
            updatedAt = record.get(o.UPDATED_AT)?.let(::toOffsetDateTime),
            deletedAt = record.get(o.DELETED_AT)?.let(::toOffsetDateTime)
        )
    }

    private fun toOffsetDateTime(value: LocalDateTime): OffsetDateTime {
        return value.atOffset(ZoneOffset.UTC)
    }

    private fun toLocalDateTime(dateTime: OffsetDateTime?): LocalDateTime? {
        return dateTime?.toLocalDateTime()
    }
}
