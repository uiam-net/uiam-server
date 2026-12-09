package net.uiam.metadata.identity.repository

import org.jooq.Condition
import org.jooq.DSLContext
import org.springframework.stereotype.Repository
import net.uiam.db.tables.IdentityTagBindings
import net.uiam.metadata.identity.domain.entity.IdentityTagBindingEntity
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import java.time.OffsetDateTime

/**
 * 述人标签绑定仓储（identity_tag_bindings）。模板同 TaxonomyTermRepository：
 * set-based 写、prepareForInsert 回填 snowflake id + UUIDv7、手写映射；
 * 显式 tenantId/spaceId 条件基线（与 core 侧隔离约定一致）。
 */
@Repository
open class IdentityTagBindingRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator,
) {

    private val t = IdentityTagBindings.IDENTITY_TAG_BINDINGS

    fun findActive(tenantId: Long, spaceId: Long, identityId: Long, termId: Long): IdentityTagBindingEntity? =
        dsl.selectFrom(t)
            .where(baseline(tenantId, spaceId))
            .and(t.IDENTITY_ID.eq(identityId))
            .and(t.TERM_ID.eq(termId))
            .and(t.UNBOUND_AT.isNull)
            .fetchOne()
            ?.let(::map)

    fun listActiveByIdentity(tenantId: Long, spaceId: Long, identityId: Long): List<IdentityTagBindingEntity> =
        dsl.selectFrom(t)
            .where(baseline(tenantId, spaceId))
            .and(t.IDENTITY_ID.eq(identityId))
            .and(t.UNBOUND_AT.isNull)
            .orderBy(t.BOUND_AT)
            .fetch()
            .map(::map)

    fun listActiveByTerms(tenantId: Long, spaceId: Long, termIds: Collection<Long>): List<IdentityTagBindingEntity> {
        if (termIds.isEmpty()) return emptyList()
        return dsl.selectFrom(t)
            .where(baseline(tenantId, spaceId))
            .and(t.TERM_ID.`in`(termIds))
            .and(t.UNBOUND_AT.isNull)
            .orderBy(t.IDENTITY_ID, t.TERM_ID)
            .fetch()
            .map(::map)
    }

    fun listActiveBySource(tenantId: Long, spaceId: Long, identityId: Long, source: String): List<IdentityTagBindingEntity> =
        dsl.selectFrom(t)
            .where(baseline(tenantId, spaceId))
            .and(t.IDENTITY_ID.eq(identityId))
            .and(t.SOURCE.eq(source))
            .and(t.UNBOUND_AT.isNull)
            .fetch()
            .map(::map)

    fun insert(entity: IdentityTagBindingEntity): Int {
        prepareForInsert(entity)
        return dsl.insertInto(t)
            .set(t.ID, entity.id)
            .set(t.UUID, entity.uuid)
            .set(t.TENANT_ID, entity.tenantId)
            .set(t.SPACE_ID, entity.spaceId)
            .set(t.IDENTITY_ID, entity.identityId)
            .set(t.TERM_ID, entity.termId)
            .set(t.SOURCE, entity.source)
            .set(t.BOUND_AT, entity.boundAt)
            .set(t.UNBOUND_AT, entity.unboundAt)
            .execute()
    }

    fun unbind(id: Long) {
        dsl.update(t)
            .set(t.UNBOUND_AT, OffsetDateTime.now())
            .where(t.ID.eq(id))
            .and(t.UNBOUND_AT.isNull)
            .execute()
    }

    private fun baseline(tenantId: Long, spaceId: Long): Condition =
        t.TENANT_ID.eq(tenantId).and(t.SPACE_ID.eq(spaceId))

    private fun prepareForInsert(entity: IdentityTagBindingEntity) {
        if (entity.id == null) {
            entity.id = snowflakeIdGenerator.nextId()
        }
        if (entity.uuid.isNullOrBlank()) {
            entity.uuid = UuidUtils.generateV7()
        }
        if (entity.boundAt == null) {
            entity.boundAt = OffsetDateTime.now()
        }
    }

    private fun map(record: org.jooq.Record): IdentityTagBindingEntity =
        IdentityTagBindingEntity(
            id = record.get(t.ID), uuid = record.get(t.UUID),
            tenantId = record.get(t.TENANT_ID), spaceId = record.get(t.SPACE_ID),
            identityId = record.get(t.IDENTITY_ID), termId = record.get(t.TERM_ID),
            source = record.get(t.SOURCE), boundAt = record.get(t.BOUND_AT),
            unboundAt = record.get(t.UNBOUND_AT),
        )
}
