package net.uiam.core.repository

import net.uiam.core.domain.entity.TenantConfigEntity
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import org.jooq.Condition
import org.jooq.DSLContext
import org.jooq.Record
import org.jooq.SortField
import org.springframework.stereotype.Repository
import tech.zhenbei.unilibs.jooq.extension.pageSelect
import net.uiam.db.tables.TenantConfigs
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset

@Repository
open class TenantConfigRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator
) {

    // 生成的类型安全表/字段（替代手写 DSL.field(DSL.name(...))）
    private val t = TenantConfigs.TENANT_CONFIGS
    private val table = t
    private val allFields = t.fields()

    // region Public methods

    open fun findTenantConfig(tenantId: Long, key: String): TenantConfigEntity? {
        return dsl.select(*allFields)
            .from(table)
            .where(t.TENANT_ID.eq(tenantId))
            .and(t.CONFIG_KEY.eq(key))
            .and(t.DELETED_AT.isNull)
            .limit(1)
            .fetchOne(::mapTenantConfig)
    }

    open fun listTenantConfigs(
        tenantId: Long,
        group: String? = null,
        publicOnly: Boolean? = null
    ): List<TenantConfigEntity> {
        var condition: Condition = t.TENANT_ID.eq(tenantId)
            .and(t.DELETED_AT.isNull)

        if (!group.isNullOrBlank()) {
            condition = condition.and(t.CONFIG_GROUP.eq(group))
        }
        publicOnly?.let { condition = condition.and(t.IS_PUBLIC.eq(it)) }

        return dsl.select(*allFields)
            .from(table)
            .where(condition)
            .orderBy(t.UPDATED_AT.desc(), t.CREATED_AT.desc())
            .fetch(::mapTenantConfig)
    }

    /**
     * 租户配置列表（统一查询标准入口）。
     *
     * 基线谓词（tenant + 软删）在仓储层强制追加，[extraCondition] 是
     * TenantConfigRsqlFilterAdapter 编译产物（filter/q），二者 AND——目标租户由
     * controller 的 legacy `tenantId` 参数（系统管理员语义）决定，查询语言不能绕过。
     * 排序经 [SortField] 白名单映射传入，默认由调用方传 DEFAULT_SORT。
     */
    open fun pageTenantConfigsByFilter(
        tenantId: Long,
        extraCondition: Condition?,
        orderBy: Collection<SortField<*>>,
        pageNum: Long,
        pageSize: Long
    ): PageResult<TenantConfigEntity> {
        var condition: Condition = t.TENANT_ID.eq(tenantId).and(t.DELETED_AT.isNull)
        extraCondition?.let { condition = condition.and(it) }
        return dsl.pageSelect(
            table, condition, orderBy,
            pageNum, pageSize, ::mapTenantConfig, *allFields
        )
    }

    open fun insertTenantConfig(entity: TenantConfigEntity): Int {
        prepareTenantConfigForInsert(entity)
        return dsl.insertInto(table)
            .set(t.ID, entity.id)
            .set(t.UUID, entity.uuid)
            .set(t.TENANT_ID, entity.tenantId)
            .set(t.CONFIG_KEY, entity.configKey)
            .set(t.CONFIG_VALUE, entity.configValue)
            .set(t.DATA_TYPE, entity.dataType)
            .set(t.IS_ENCRYPTED, entity.isEncrypted)
            .set(t.DESCRIPTION, entity.description)
            .set(t.DEFAULT_VALUE, entity.defaultValue)
            .set(t.CONFIG_GROUP, entity.configGroup)
            .set(t.IS_PUBLIC, entity.isPublic)
            .set(t.IS_READONLY, entity.isReadonly)
            .set(t.CREATED_AT, toLocalDateTime(entity.createdAt))
            .set(t.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .set(t.CREATED_BY, entity.createdBy)
            .set(t.UPDATED_BY, entity.updatedBy)
            .set(t.DELETED_AT, toLocalDateTime(entity.deletedAt))
            .execute()
    }

    open fun updateTenantConfig(entity: TenantConfigEntity): Int {
        return dsl.update(table)
            .set(t.TENANT_ID, entity.tenantId)
            .set(t.CONFIG_KEY, entity.configKey)
            .set(t.CONFIG_VALUE, entity.configValue)
            .set(t.DATA_TYPE, entity.dataType)
            .set(t.IS_ENCRYPTED, entity.isEncrypted)
            .set(t.DESCRIPTION, entity.description)
            .set(t.DEFAULT_VALUE, entity.defaultValue)
            .set(t.CONFIG_GROUP, entity.configGroup)
            .set(t.IS_PUBLIC, entity.isPublic)
            .set(t.IS_READONLY, entity.isReadonly)
            .set(t.CREATED_AT, toLocalDateTime(entity.createdAt))
            .set(t.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .set(t.CREATED_BY, entity.createdBy)
            .set(t.UPDATED_BY, entity.updatedBy)
            .set(t.DELETED_AT, toLocalDateTime(entity.deletedAt))
            .where(t.ID.eq(entity.id).andTenantIdIfScoped(t))
            .execute()
    }

    open fun deleteTenantConfig(tenantId: Long, key: String): Int {
        return dsl.deleteFrom(table)
            .where(t.TENANT_ID.eq(tenantId))
            .and(t.CONFIG_KEY.eq(key))
            .execute()
    }

    // endregion

    // region Private helpers

    private fun prepareTenantConfigForInsert(entity: TenantConfigEntity) {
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

    private fun mapTenantConfig(record: Record): TenantConfigEntity {
        return TenantConfigEntity(
            id = record.get(t.ID),
            uuid = record.get(t.UUID),
            tenantId = record.get(t.TENANT_ID),
            configKey = record.get(t.CONFIG_KEY),
            configValue = record.get(t.CONFIG_VALUE),
            dataType = record.get(t.DATA_TYPE),
            isEncrypted = record.get(t.IS_ENCRYPTED),
            description = record.get(t.DESCRIPTION),
            defaultValue = record.get(t.DEFAULT_VALUE),
            configGroup = record.get(t.CONFIG_GROUP),
            isPublic = record.get(t.IS_PUBLIC),
            isReadonly = record.get(t.IS_READONLY),
            createdAt = record.get(t.CREATED_AT)?.let(::toOffsetDateTime),
            updatedAt = record.get(t.UPDATED_AT)?.let(::toOffsetDateTime),
            createdBy = record.get(t.CREATED_BY),
            updatedBy = record.get(t.UPDATED_BY),
            deletedAt = record.get(t.DELETED_AT)?.let(::toOffsetDateTime)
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
