package net.uiam.metadata.taxonomy.repository

import org.jooq.Condition
import org.jooq.DSLContext
import org.jooq.Record
import org.springframework.stereotype.Repository
import net.uiam.db.tables.MetadataTaxonomyTerms
import net.uiam.metadata.taxonomy.domain.entity.TaxonomyTermEntity
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset

/**
 * 分类词条仓储（metadata_taxonomy_terms）。
 *
 * 模板同 AttributeRepository：set-based insert/update、prepareForInsert 回填
 * snowflake id + UUIDv7 + 时间戳、手写 Record -> Entity 映射。
 *
 * 隔离约定（与 core 侧 TenantScopedQueries 扩展解耦，避免 metadata -> core-biz 反向依赖）：
 * 全部方法显式携带 tenantId/spaceId（+taxonomy）条件基线；
 * 物理删除表，无 deleted_at 谓词。
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
@Repository
open class TaxonomyTermRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator
) {

    private val t = MetadataTaxonomyTerms.METADATA_TAXONOMY_TERMS

    private val table = t
    private val allFields = t.fields()

    // ================================ Queries ================================

    open fun findById(tenantId: Long, spaceId: Long, id: Long): TaxonomyTermEntity? {
        return dsl.select(*allFields)
            .from(table)
            .where(baseline(tenantId, spaceId).and(t.ID.eq(id)))
            .limit(1)
            .fetchOne(::mapTerm)
    }

    open fun findByUuid(tenantId: Long, spaceId: Long, taxonomy: String, uuid: String): TaxonomyTermEntity? {
        return dsl.select(*allFields)
            .from(table)
            .where(baseline(tenantId, spaceId, taxonomy).and(t.UUID.eq(uuid)))
            .limit(1)
            .fetchOne(::mapTerm)
    }

    /**
     * 命名空间内全部词条，sort asc、id asc（树规模小，整取后内存组树/过滤）。
     */
    open fun listByScope(tenantId: Long, spaceId: Long, taxonomy: String): List<TaxonomyTermEntity> {
        return dsl.select(*allFields)
            .from(table)
            .where(baseline(tenantId, spaceId, taxonomy))
            .orderBy(t.SORT.asc(), t.ID.asc())
            .fetch(::mapTerm)
    }

    /**
     * 是否存在直接子词条（删除前校验）。
     */
    open fun existsByParentId(tenantId: Long, spaceId: Long, taxonomy: String, parentId: Long): Boolean {
        return (dsl.selectCount()
            .from(table)
            .where(baseline(tenantId, spaceId, taxonomy).and(t.PARENT_ID.eq(parentId)))
            .fetchOne(0, Long::class.java) ?: 0L) > 0
    }

    // ================================ Mutations ================================

    open fun insert(entity: TaxonomyTermEntity): Int {
        prepareForInsert(entity)
        return dsl.insertInto(table)
            .set(t.ID, entity.id)
            .set(t.UUID, entity.uuid)
            .set(t.TENANT_ID, entity.tenantId)
            .set(t.SPACE_ID, entity.spaceId)
            .set(t.TAXONOMY, entity.taxonomy)
            .set(t.CATEGORY, entity.category)
            .set(t.PARENT_ID, entity.parentId)
            .set(t.NAME, entity.name)
            .set(t.DESCRIPTION, entity.description)
            .set(t.STATUS, entity.status)
            .set(t.SORT, entity.sort)
            .set(t.CREATED_BY, entity.createdBy)
            .set(t.CREATED_AT, toLocalDateTime(entity.createdAt))
            .set(t.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .execute()
    }

    open fun update(entity: TaxonomyTermEntity): Int {
        return dsl.update(table)
            .set(t.CATEGORY, entity.category)
            .set(t.PARENT_ID, entity.parentId)
            .set(t.NAME, entity.name)
            .set(t.DESCRIPTION, entity.description)
            .set(t.STATUS, entity.status)
            .set(t.SORT, entity.sort)
            .set(t.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .where(t.ID.eq(entity.id).and(t.TENANT_ID.eq(entity.tenantId)).and(t.SPACE_ID.eq(entity.spaceId)))
            .execute()
    }

    /**
     * 物理删除，返回受影响行数。
     */
    open fun deleteById(tenantId: Long, spaceId: Long, id: Long): Int {
        return dsl.deleteFrom(table)
            .where(baseline(tenantId, spaceId).and(t.ID.eq(id)))
            .execute()
    }

    // ================================ Private Helpers ================================

    private fun baseline(tenantId: Long, spaceId: Long): Condition {
        return t.TENANT_ID.eq(tenantId)
            .and(t.SPACE_ID.eq(spaceId))
    }

    private fun baseline(tenantId: Long, spaceId: Long, taxonomy: String): Condition {
        return baseline(tenantId, spaceId)
            .and(t.TAXONOMY.eq(taxonomy))
    }

    private fun prepareForInsert(entity: TaxonomyTermEntity) {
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

    private fun mapTerm(record: Record): TaxonomyTermEntity {
        return TaxonomyTermEntity(
            id = record.get(t.ID),
            uuid = record.get(t.UUID),
            tenantId = record.get(t.TENANT_ID),
            spaceId = record.get(t.SPACE_ID),
            taxonomy = record.get(t.TAXONOMY),
            category = record.get(t.CATEGORY),
            parentId = record.get(t.PARENT_ID),
            name = record.get(t.NAME),
            description = record.get(t.DESCRIPTION),
            status = record.get(t.STATUS) ?: "ACTIVE",
            sort = record.get(t.SORT) ?: 0,
            createdBy = record.get(t.CREATED_BY),
            createdAt = record.get(t.CREATED_AT)?.let(::toOffsetDateTime),
            updatedAt = record.get(t.UPDATED_AT)?.let(::toOffsetDateTime)
        )
    }

    private fun toOffsetDateTime(value: LocalDateTime): OffsetDateTime {
        return value.atOffset(ZoneOffset.UTC)
    }

    private fun toLocalDateTime(dateTime: OffsetDateTime?): LocalDateTime? {
        return dateTime?.toLocalDateTime()
    }
}
