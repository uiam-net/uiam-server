package net.uiam.authn.repository

import org.jooq.Condition
import org.jooq.DSLContext
import org.jooq.Record
import org.springframework.stereotype.Repository
import net.uiam.authn.domain.entity.AppAccessPolicyEntity
import net.uiam.authn.domain.enums.AppPolicyEffect
import net.uiam.authn.domain.enums.AppPolicySubjectType
import net.uiam.core.repository.andTenantIdIfScoped
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import net.uiam.db.tables.AuthnAppAccessPolicies
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset

/**
 * Repository for [AuthnAppAccessPolicies] (应用访问策略表).
 *
 * - [findByTenantAndSpace] supports the visibility algorithm: `spaceIds` may contain both
 *   `null` (tenant-global policies) and concrete space ids, and is compiled into a single
 *   `space_id IS NULL OR space_id IN (...)` predicate.
 * - [softDelete] is an idempotent soft delete (only touches rows where `deleted_at IS NULL`).
 */
@Repository
open class AppAccessPolicyRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator,
) {
    private val t = AuthnAppAccessPolicies.AUTHN_APP_ACCESS_POLICIES
    private val allFields = t.fields()

    /**
     * Returns all non-deleted policies for [tenantId] whose [spaceId] matches any of
     * [spaceIds]. A `null` entry in [spaceIds] matches tenant-global policies
     * (`space_id IS NULL`). Returns an empty list if [spaceIds] is empty.
     */
    open fun findByTenantAndSpace(tenantId: Long, spaceIds: List<Long?>): List<AppAccessPolicyEntity> {
        if (spaceIds.isEmpty()) return emptyList()
        val cond: Condition = t.DELETED_AT.isNull
            .and(t.TENANT_ID.eq(tenantId))
            .and(buildSpaceCondition(spaceIds))
        return dsl.select(*allFields).from(t).where(cond).fetch(::map)
    }

    /**
     * Builds the `space_id` predicate:
     *  - mixed null + concrete  -> `space_id IS NULL OR space_id IN (...)`
     *  - only null              -> `space_id IS NULL`
     *  - only concrete          -> `space_id IN (...)`
     */
    private fun buildSpaceCondition(spaceIds: List<Long?>): Condition {
        val nonNull = spaceIds.filterNotNull()
        return when {
            null in spaceIds && nonNull.isNotEmpty() ->
                t.SPACE_ID.isNull.or(t.SPACE_ID.`in`(nonNull))
            null in spaceIds ->
                t.SPACE_ID.isNull
            else ->
                t.SPACE_ID.`in`(nonNull)
        }
    }

    /**
     * Inserts [e], backfilling `id`/`uuid`/`createdAt`/`updatedAt` when absent.
     * Returns the affected row count.
     */
    open fun insert(e: AppAccessPolicyEntity): Int {
        val now = OffsetDateTime.now()
        if (e.id == null) e.id = snowflakeIdGenerator.nextId()
        if (e.uuid.isNullOrBlank()) e.uuid = UuidUtils.generateV7()
        if (e.createdAt == null) e.createdAt = now
        if (e.updatedAt == null) e.updatedAt = now
        return dsl.insertInto(t)
            .set(t.ID, e.id).set(t.UUID, e.uuid).set(t.TENANT_ID, e.tenantId)
            .set(t.APP_ID, e.appId).set(t.SPACE_ID, e.spaceId)
            .set(t.SUBJECT_TYPE, e.subjectType?.name)
            .set(t.SUBJECT_ID, e.subjectId)
            .set(t.EFFECT, e.effect.name)
            .set(t.SOURCE_TYPE, e.sourceType)
            .set(t.EXPIRES_AT, toLocalDateTime(e.expiresAt))
            .set(t.CREATED_BY, e.createdBy)
            .set(t.CREATED_AT, toLocalDateTime(e.createdAt))
            .set(t.UPDATED_AT, toLocalDateTime(e.updatedAt))
            .execute()
    }

    /**
     * Idempotently soft-deletes the row with [id] by setting `deleted_at`/`deleted_by`.
     * Only touches rows that are not already soft-deleted. Returns the affected row count.
     */
    open fun softDelete(id: Long, deletedBy: Long?): Int =
        dsl.update(t)
            .set(t.DELETED_AT, toLocalDateTime(OffsetDateTime.now()))
            .set(t.DELETED_BY, deletedBy)
            .where(t.ID.eq(id).and(t.DELETED_AT.isNull).andTenantIdIfScoped(t))
            .execute()

    private fun map(r: Record) = AppAccessPolicyEntity(
        id = r.get(t.ID), uuid = r.get(t.UUID), tenantId = r.get(t.TENANT_ID),
        appId = r.get(t.APP_ID), spaceId = r.get(t.SPACE_ID),
        subjectType = r.get(t.SUBJECT_TYPE)?.let { AppPolicySubjectType.of(it) },
        subjectId = r.get(t.SUBJECT_ID),
        effect = r.get(t.EFFECT)?.let { AppPolicyEffect.of(it) } ?: AppPolicyEffect.ALLOW,
        sourceType = r.get(t.SOURCE_TYPE) ?: "DIRECT",
        expiresAt = r.get(t.EXPIRES_AT)?.let(::toOffsetDateTime),
        createdBy = r.get(t.CREATED_BY), updatedBy = r.get(t.UPDATED_BY), deletedBy = r.get(t.DELETED_BY),
        createdAt = r.get(t.CREATED_AT)?.let(::toOffsetDateTime),
        updatedAt = r.get(t.UPDATED_AT)?.let(::toOffsetDateTime),
        deletedAt = r.get(t.DELETED_AT)?.let(::toOffsetDateTime),
    )

    private fun toOffsetDateTime(value: LocalDateTime): OffsetDateTime = value.atOffset(ZoneOffset.UTC)
    private fun toLocalDateTime(dateTime: OffsetDateTime?): LocalDateTime? = dateTime?.toLocalDateTime()
}
