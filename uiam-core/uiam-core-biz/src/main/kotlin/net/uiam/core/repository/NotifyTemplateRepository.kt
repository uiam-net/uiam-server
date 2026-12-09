package net.uiam.core.repository

import net.uiam.core.domain.entity.NotifyTemplateEntity
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.jooq.extension.pageSelect
import org.jooq.Condition
import org.jooq.DSLContext
import org.jooq.Record
import org.jooq.SortField
import org.springframework.stereotype.Repository
import net.uiam.db.tables.NotifyTemplates
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset

/**
 * 通知模板 Repository
 *
 * @author UIAM Team
 */
@Repository
open class NotifyTemplateRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator
) {
    private val t = NotifyTemplates.NOTIFY_TEMPLATES

    private val allFields = arrayOf(
        t.ID, t.UUID, t.TENANT_ID, t.SPACE_ID, t.CODE, t.NAME, t.CHANNEL, t.SIGNATURE,
        t.TITLE, t.CONTENT, t.VARIABLES, t.DESCRIPTION, t.LOCALE, t.STATUS,
        t.CREATED_BY, t.CREATED_AT, t.UPDATED_BY, t.UPDATED_AT, t.DELETED_AT
    )

    open fun findById(id: Long): NotifyTemplateEntity? =
        dsl.select(*allFields).from(t).where(t.ID.eq(id).andTenantIdIfScoped(t)).and(t.DELETED_AT.isNull).fetchOne(::map)

    open fun findByUuid(uuid: String): NotifyTemplateEntity? =
        dsl.select(*allFields).from(t).where(t.UUID.eq(uuid).andTenantIdIfScoped(t)).and(t.DELETED_AT.isNull).fetchOne(::map)

    open fun findByCode(tenantId: Long, spaceId: Long, code: String): NotifyTemplateEntity? =
        dsl.select(*allFields).from(t)
            .where(t.TENANT_ID.eq(tenantId)).and(t.SPACE_ID.eq(spaceId))
            .and(t.CODE.eq(code)).and(t.DELETED_AT.isNull)
            .fetchOne(::map)

    /**
     * 通知模板列表（统一查询标准入口）。
     *
     * 基线谓词（tenant + space + 软删）在仓储层强制追加，[extraCondition] 是
     * NotifyTemplateRsqlFilterAdapter 编译产物（filter/q），二者 AND——作用域边界不可被
     * 查询语言覆盖。排序经 [SortField] 白名单映射传入，默认由调用方传 DEFAULT_SORT。
     */
    open fun pageTemplatesByFilter(
        tenantId: Long, spaceId: Long,
        extraCondition: Condition?,
        orderBy: Collection<SortField<*>>,
        pageNum: Long, pageSize: Long
    ): PageResult<NotifyTemplateEntity> {
        var condition: Condition = t.DELETED_AT.isNull
            .and(t.TENANT_ID.eq(tenantId)).and(t.SPACE_ID.eq(spaceId))
        extraCondition?.let { condition = condition.and(it) }
        return dsl.pageSelect(t, condition, orderBy, pageNum, pageSize, ::map, *allFields)
    }

    open fun insert(entity: NotifyTemplateEntity): Int {
        prepareForInsert(entity)
        return dsl.insertInto(t)
            .set(t.ID, entity.id).set(t.UUID, entity.uuid)
            .set(t.TENANT_ID, entity.tenantId).set(t.SPACE_ID, entity.spaceId)
            .set(t.CODE, entity.code).set(t.NAME, entity.name)
            .set(t.CHANNEL, entity.channel).set(t.SIGNATURE, entity.signature)
            .set(t.TITLE, entity.title).set(t.CONTENT, entity.content)
            .set(t.VARIABLES, entity.variables).set(t.DESCRIPTION, entity.description)
            .set(t.LOCALE, entity.locale).set(t.STATUS, entity.status)
            .set(t.CREATED_BY, entity.createdBy).set(t.UPDATED_BY, entity.updatedBy)
            .set(t.CREATED_AT, toLocalDateTime(entity.createdAt))
            .set(t.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .execute()
    }

    open fun update(entity: NotifyTemplateEntity): Int {
        return dsl.update(t)
            .set(t.NAME, entity.name).set(t.CHANNEL, entity.channel).set(t.SIGNATURE, entity.signature)
            .set(t.TITLE, entity.title).set(t.CONTENT, entity.content)
            .set(t.VARIABLES, entity.variables).set(t.DESCRIPTION, entity.description)
            .set(t.LOCALE, entity.locale).set(t.STATUS, entity.status)
            .set(t.UPDATED_BY, entity.updatedBy).set(t.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .where(t.ID.eq(entity.id).andTenantIdIfScoped(t)).and(t.DELETED_AT.isNull)
            .execute()
    }

    open fun softDelete(id: Long, operator: String?): Int =
        dsl.update(t).set(t.DELETED_AT, LocalDateTime.now()).set(t.UPDATED_BY, operator)
            .set(t.UPDATED_AT, LocalDateTime.now())
            .where(t.ID.eq(id).andTenantIdIfScoped(t)).and(t.DELETED_AT.isNull).execute()

    private fun prepareForInsert(entity: NotifyTemplateEntity) {
        val now = OffsetDateTime.now()
        if (entity.id == null) entity.id = snowflakeIdGenerator.nextId()
        if (entity.uuid.isNullOrBlank()) entity.uuid = UuidUtils.generateV7()
        if (entity.createdAt == null) entity.createdAt = now
        if (entity.updatedAt == null) entity.updatedAt = now
    }

    private fun map(record: Record): NotifyTemplateEntity = NotifyTemplateEntity(
        id = record.get(t.ID), uuid = record.get(t.UUID),
        tenantId = record.get(t.TENANT_ID), spaceId = record.get(t.SPACE_ID) ?: 0,
        code = record.get(t.CODE), name = record.get(t.NAME),
        channel = record.get(t.CHANNEL) ?: "inbox", signature = record.get(t.SIGNATURE),
        title = record.get(t.TITLE), content = record.get(t.CONTENT),
        variables = record.get(t.VARIABLES), description = record.get(t.DESCRIPTION),
        locale = record.get(t.LOCALE) ?: "zh-CN", status = record.get(t.STATUS) ?: 1,
        createdBy = record.get(t.CREATED_BY), createdAt = record.get(t.CREATED_AT)?.let(::toOffsetDateTime),
        updatedBy = record.get(t.UPDATED_BY), updatedAt = record.get(t.UPDATED_AT)?.let(::toOffsetDateTime),
        deletedAt = record.get(t.DELETED_AT)?.let(::toOffsetDateTime)
    )

    private fun toOffsetDateTime(value: LocalDateTime): OffsetDateTime = value.atOffset(ZoneOffset.UTC)
    private fun toLocalDateTime(value: OffsetDateTime?): LocalDateTime? = value?.toLocalDateTime()
}
