package net.uiam.core.repository

import net.uiam.core.domain.entity.SystemConfigEntity
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.jooq.extension.pageSelect
import org.jooq.Condition
import org.jooq.DSLContext
import org.jooq.Record
import org.jooq.SortField
import org.springframework.stereotype.Repository
import net.uiam.db.tables.SysConfigs
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset

/**
 * 系统配置 Repository
 *
 * @author UIAM Team
 */
@Repository
open class SystemConfigRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator
) {

    private val t = SysConfigs.SYS_CONFIGS

    private val allFields = arrayOf(
        t.ID, t.UUID, t.TENANT_ID, t.SPACE_ID, t.CATEGORY,
        t.CONFIG_KEY, t.CONFIG_VALUE, t.VALUE_TYPE, t.DESCRIPTION,
        t.IS_SYSTEM, t.VISIBLE, t.STATUS,
        t.CREATED_BY, t.CREATED_AT, t.UPDATED_BY, t.UPDATED_AT, t.DELETED_AT
    )

    // ================================ Query ================================

    open fun findById(id: Long): SystemConfigEntity? {
        return dsl.select(*allFields).from(t)
            .where(t.ID.eq(id).andTenantIdIfScoped(t))
            .and(t.DELETED_AT.isNull)
            .fetchOne(::map)
    }

    open fun findByUuid(uuid: String): SystemConfigEntity? {
        return dsl.select(*allFields).from(t)
            .where(t.UUID.eq(uuid).andTenantIdIfScoped(t))
            .and(t.DELETED_AT.isNull)
            .fetchOne(::map)
    }

    open fun findByKey(tenantId: Long, spaceId: Long, key: String): SystemConfigEntity? {
        return dsl.select(*allFields).from(t)
            .where(t.TENANT_ID.eq(tenantId))
            .and(t.SPACE_ID.eq(spaceId))
            .and(t.CONFIG_KEY.eq(key))
            .and(t.DELETED_AT.isNull)
            .fetchOne(::map)
    }

    open fun listByCategory(tenantId: Long, spaceId: Long, category: String): List<SystemConfigEntity> {
        val condition = baseCondition(tenantId, spaceId)
            .and(t.CATEGORY.eq(category))
            .and(t.VISIBLE.eq(1))
        return dsl.select(*allFields).from(t)
            .where(condition)
            .orderBy(t.CONFIG_KEY.asc())
            .fetch(::map)
    }

    open fun listByTenant(tenantId: Long, spaceId: Long): List<SystemConfigEntity> {
        return dsl.select(*allFields).from(t)
            .where(baseCondition(tenantId, spaceId))
            .orderBy(t.CATEGORY.asc(), t.CONFIG_KEY.asc())
            .fetch(::map)
    }

    /**
     * 系统配置列表（统一查询标准入口）。
     *
     * 基线谓词（tenant + space + 软删；系统租户为 0/0 全局）在仓储层强制追加，
     * [extraCondition] 是 SystemConfigRsqlFilterAdapter 编译产物（filter/q），二者 AND——
     * 作用域边界不可被查询语言覆盖。排序经 [SortField] 白名单映射传入，默认由调用方传 DEFAULT_SORT。
     */
    open fun pageConfigsByFilter(
        tenantId: Long,
        spaceId: Long,
        extraCondition: Condition?,
        orderBy: Collection<SortField<*>>,
        pageNum: Long,
        pageSize: Long
    ): PageResult<SystemConfigEntity> {
        var condition: Condition = baseCondition(tenantId, spaceId)
        extraCondition?.let { condition = condition.and(it) }
        return dsl.pageSelect(t, condition, orderBy, pageNum, pageSize, ::map, *allFields)
    }

    // ================================ Mutation ================================

    open fun insert(entity: SystemConfigEntity): Int {
        prepareForInsert(entity)
        return dsl.insertInto(t)
            .set(t.ID, entity.id)
            .set(t.UUID, entity.uuid)
            .set(t.TENANT_ID, entity.tenantId)
            .set(t.SPACE_ID, entity.spaceId)
            .set(t.CATEGORY, entity.category)
            .set(t.CONFIG_KEY, entity.configKey)
            .set(t.CONFIG_VALUE, entity.configValue)
            .set(t.VALUE_TYPE, entity.valueType)
            .set(t.DESCRIPTION, entity.description)
            .set(t.IS_SYSTEM, entity.isSystem)
            .set(t.VISIBLE, entity.visible)
            .set(t.STATUS, entity.status)
            .set(t.CREATED_BY, entity.createdBy)
            .set(t.UPDATED_BY, entity.updatedBy)
            .set(t.CREATED_AT, toLocalDateTime(entity.createdAt))
            .set(t.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .execute()
    }

    open fun update(entity: SystemConfigEntity): Int {
        return dsl.update(t)
            .set(t.CATEGORY, entity.category)
            .set(t.CONFIG_VALUE, entity.configValue)
            .set(t.VALUE_TYPE, entity.valueType)
            .set(t.DESCRIPTION, entity.description)
            .set(t.VISIBLE, entity.visible)
            .set(t.STATUS, entity.status)
            .set(t.UPDATED_BY, entity.updatedBy)
            .set(t.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .where(t.ID.eq(entity.id).andTenantIdIfScoped(t))
            .and(t.DELETED_AT.isNull)
            .execute()
    }

    open fun softDelete(id: Long, operator: String?): Int {
        return dsl.update(t)
            .set(t.DELETED_AT, LocalDateTime.now())
            .set(t.UPDATED_BY, operator)
            .set(t.UPDATED_AT, LocalDateTime.now())
            .where(t.ID.eq(id).andTenantIdIfScoped(t))
            .and(t.DELETED_AT.isNull)
            .execute()
    }

    // ================================ Helpers ================================

    private fun baseCondition(tenantId: Long, spaceId: Long): Condition {
        return t.DELETED_AT.isNull
            .and(t.TENANT_ID.eq(tenantId))
            .and(t.SPACE_ID.eq(spaceId))
    }

    private fun prepareForInsert(entity: SystemConfigEntity) {
        val now = OffsetDateTime.now()
        if (entity.id == null) {
            entity.id = snowflakeIdGenerator.nextId()
        }
        if (entity.uuid.isNullOrBlank()) {
            entity.uuid = UuidUtils.generateV7()
        }
        if (entity.createdAt == null) entity.createdAt = now
        if (entity.updatedAt == null) entity.updatedAt = now
    }

    private fun map(record: Record): SystemConfigEntity {
        return SystemConfigEntity(
            id = record.get(t.ID),
            uuid = record.get(t.UUID),
            tenantId = record.get(t.TENANT_ID),
            spaceId = record.get(t.SPACE_ID) ?: 0,
            category = record.get(t.CATEGORY) ?: "common",
            configKey = record.get(t.CONFIG_KEY),
            configValue = record.get(t.CONFIG_VALUE),
            valueType = record.get(t.VALUE_TYPE) ?: "string",
            description = record.get(t.DESCRIPTION),
            isSystem = record.get(t.IS_SYSTEM) ?: 0,
            visible = record.get(t.VISIBLE) ?: 1,
            status = record.get(t.STATUS) ?: 1,
            createdBy = record.get(t.CREATED_BY),
            createdAt = record.get(t.CREATED_AT)?.let(::toOffsetDateTime),
            updatedBy = record.get(t.UPDATED_BY),
            updatedAt = record.get(t.UPDATED_AT)?.let(::toOffsetDateTime),
            deletedAt = record.get(t.DELETED_AT)?.let(::toOffsetDateTime)
        )
    }

    private fun toOffsetDateTime(value: LocalDateTime): OffsetDateTime =
        value.atOffset(ZoneOffset.UTC)

    private fun toLocalDateTime(value: OffsetDateTime?): LocalDateTime? =
        value?.toLocalDateTime()
}
