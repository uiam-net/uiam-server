package net.uiam.core.repository

import net.uiam.core.domain.entity.SensitiveWordEntity
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.jooq.extension.pageSelect
import org.jooq.Condition
import org.jooq.DSLContext
import org.jooq.Record
import org.jooq.SortField
import org.springframework.stereotype.Repository
import net.uiam.db.tables.SysSensitiveWords
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset

/**
 * 敏感词 Repository
 *
 * @author UIAM Team
 */
@Repository
open class SensitiveWordRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator
) {
    private val t = SysSensitiveWords.SYS_SENSITIVE_WORDS

    private val allFields = arrayOf(
        t.ID, t.UUID, t.TENANT_ID, t.SPACE_ID, t.NAME, t.WORD, t.CATEGORY,
        t.ACTION, t.REPLACEMENT, t.DESCRIPTION, t.STATUS,
        t.CREATED_BY, t.CREATED_AT, t.UPDATED_BY, t.UPDATED_AT, t.DELETED_AT
    )

    open fun findById(id: Long): SensitiveWordEntity? =
        dsl.select(*allFields).from(t).where(t.ID.eq(id).andTenantIdIfScoped(t)).and(t.DELETED_AT.isNull).fetchOne(::map)

    open fun findByUuid(uuid: String): SensitiveWordEntity? =
        dsl.select(*allFields).from(t).where(t.UUID.eq(uuid).andTenantIdIfScoped(t)).and(t.DELETED_AT.isNull).fetchOne(::map)

    open fun findByWord(tenantId: Long, spaceId: Long, word: String): SensitiveWordEntity? =
        dsl.select(*allFields).from(t)
            .where(t.TENANT_ID.eq(tenantId)).and(t.SPACE_ID.eq(spaceId))
            .and(t.WORD.eq(word)).and(t.DELETED_AT.isNull)
            .fetchOne(::map)

    /**
     * 敏感词列表（统一查询标准入口）。
     *
     * 基线谓词（tenant + space + 软删）在仓储层强制追加，[extraCondition] 是
     * SensitiveWordRsqlFilterAdapter 编译产物（filter/q），二者 AND——作用域边界不可被
     * 查询语言覆盖。排序经 [SortField] 白名单映射传入，默认由调用方传 DEFAULT_SORT。
     */
    open fun pageSensitiveWordsByFilter(
        tenantId: Long, spaceId: Long,
        extraCondition: Condition?,
        orderBy: Collection<SortField<*>>,
        pageNum: Long, pageSize: Long
    ): PageResult<SensitiveWordEntity> {
        var condition: Condition = t.DELETED_AT.isNull
            .and(t.TENANT_ID.eq(tenantId)).and(t.SPACE_ID.eq(spaceId))
        extraCondition?.let { condition = condition.and(it) }
        return dsl.pageSelect(t, condition, orderBy, pageNum, pageSize, ::map, *allFields)
    }

    /** 加载当前作用域全部启用的敏感词（用于内存匹配） */
    open fun listActive(tenantId: Long, spaceId: Long): List<SensitiveWordEntity> =
        dsl.select(*allFields).from(t)
            .where(t.DELETED_AT.isNull).and(t.STATUS.eq(1))
            .and(t.TENANT_ID.eq(tenantId)).and(t.SPACE_ID.eq(spaceId))
            .fetch(::map)

    open fun insert(entity: SensitiveWordEntity): Int {
        prepareForInsert(entity)
        return dsl.insertInto(t)
            .set(t.ID, entity.id).set(t.UUID, entity.uuid)
            .set(t.TENANT_ID, entity.tenantId).set(t.SPACE_ID, entity.spaceId)
            .set(t.NAME, entity.name).set(t.WORD, entity.word)
            .set(t.CATEGORY, entity.category).set(t.ACTION, entity.action)
            .set(t.REPLACEMENT, entity.replacement).set(t.DESCRIPTION, entity.description)
            .set(t.STATUS, entity.status)
            .set(t.CREATED_BY, entity.createdBy).set(t.UPDATED_BY, entity.updatedBy)
            .set(t.CREATED_AT, toLocalDateTime(entity.createdAt))
            .set(t.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .execute()
    }

    open fun update(entity: SensitiveWordEntity): Int {
        return dsl.update(t)
            .set(t.NAME, entity.name).set(t.WORD, entity.word)
            .set(t.CATEGORY, entity.category).set(t.ACTION, entity.action)
            .set(t.REPLACEMENT, entity.replacement).set(t.DESCRIPTION, entity.description)
            .set(t.STATUS, entity.status)
            .set(t.UPDATED_BY, entity.updatedBy).set(t.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .where(t.ID.eq(entity.id).andTenantIdIfScoped(t)).and(t.DELETED_AT.isNull)
            .execute()
    }

    open fun softDelete(id: Long, operator: String?): Int =
        dsl.update(t).set(t.DELETED_AT, LocalDateTime.now()).set(t.UPDATED_BY, operator)
            .set(t.UPDATED_AT, LocalDateTime.now())
            .where(t.ID.eq(id).andTenantIdIfScoped(t)).and(t.DELETED_AT.isNull).execute()

    private fun prepareForInsert(entity: SensitiveWordEntity) {
        val now = OffsetDateTime.now()
        if (entity.id == null) entity.id = snowflakeIdGenerator.nextId()
        if (entity.uuid.isNullOrBlank()) entity.uuid = UuidUtils.generateV7()
        if (entity.createdAt == null) entity.createdAt = now
        if (entity.updatedAt == null) entity.updatedAt = now
    }

    private fun map(record: Record): SensitiveWordEntity = SensitiveWordEntity(
        id = record.get(t.ID), uuid = record.get(t.UUID),
        tenantId = record.get(t.TENANT_ID), spaceId = record.get(t.SPACE_ID) ?: 0,
        name = record.get(t.NAME), word = record.get(t.WORD),
        category = record.get(t.CATEGORY) ?: "other", action = record.get(t.ACTION) ?: "block",
        replacement = record.get(t.REPLACEMENT), description = record.get(t.DESCRIPTION),
        status = record.get(t.STATUS) ?: 1,
        createdBy = record.get(t.CREATED_BY), createdAt = record.get(t.CREATED_AT)?.let(::toOffsetDateTime),
        updatedBy = record.get(t.UPDATED_BY), updatedAt = record.get(t.UPDATED_AT)?.let(::toOffsetDateTime),
        deletedAt = record.get(t.DELETED_AT)?.let(::toOffsetDateTime)
    )

    private fun toOffsetDateTime(value: LocalDateTime): OffsetDateTime = value.atOffset(ZoneOffset.UTC)
    private fun toLocalDateTime(value: OffsetDateTime?): LocalDateTime? = value?.toLocalDateTime()
}
