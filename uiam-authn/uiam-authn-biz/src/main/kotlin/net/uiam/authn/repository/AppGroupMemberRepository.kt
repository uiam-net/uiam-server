package net.uiam.authn.repository

import org.jooq.DSLContext
import org.springframework.stereotype.Repository
import net.uiam.authn.domain.entity.AppGroupMemberEntity
import net.uiam.core.repository.andTenantIdIfScoped
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import net.uiam.db.tables.AuthnAppGroupMembers
import java.time.LocalDateTime
import java.time.OffsetDateTime

/**
 * Repository for [AuthnAppGroupMembers] (应用-分组关联表).
 *
 * One application may belong to many groups, and one group may contain many applications.
 * This repository serves two lookup directions used by the visibility algorithm:
 *  - [findAppIdsByGroupIds] resolves, for a set of groups, the applications attached to each.
 *
 * - [softDelete] is an idempotent soft delete (only touches rows where `deleted_at IS NULL`).
 */
@Repository
open class AppGroupMemberRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator,
) {
    private val t = AuthnAppGroupMembers.AUTHN_APP_GROUP_MEMBERS

    /**
     * Returns a map of `groupId -> appIds` for all non-deleted memberships in [tenantId]
     * whose group is in [groupIds]. Returns an empty map if [groupIds] is empty (no query).
     *
     * Tenant isolation and soft-delete filtering are applied in SQL, so callers receive only
     * visible rows. Groups with no matching rows are simply absent from the result.
     */
    open fun findAppIdsByGroupIds(tenantId: Long, groupIds: List<Long>): Map<Long, List<Long>> {
        if (groupIds.isEmpty()) return emptyMap()
        return dsl.select(t.GROUP_ID, t.APP_ID)
            .from(t)
            .where(
                t.DELETED_AT.isNull
                    .and(t.TENANT_ID.eq(tenantId))
                    .and(t.GROUP_ID.`in`(groupIds))
            )
            .fetch()
            .map { row -> row.get(t.GROUP_ID) to row.get(t.APP_ID) }
            .groupBy({ it.first }, { it.second })
    }

    /**
     * Inserts [e], backfilling `id`/`uuid`/`createdAt` when absent. Returns the affected
     * row count.
     */
    open fun insert(e: AppGroupMemberEntity): Int {
        if (e.id == null) e.id = snowflakeIdGenerator.nextId()
        if (e.uuid.isNullOrBlank()) e.uuid = UuidUtils.generateV7()
        if (e.createdAt == null) e.createdAt = OffsetDateTime.now()
        return dsl.insertInto(t)
            .set(t.ID, e.id)
            .set(t.UUID, e.uuid)
            .set(t.TENANT_ID, e.tenantId)
            .set(t.GROUP_ID, e.groupId)
            .set(t.APP_ID, e.appId)
            .set(t.SORT_ORDER, e.sortOrder)
            .set(t.CREATED_BY, e.createdBy)
            .set(t.CREATED_AT, toLocalDateTime(e.createdAt))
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

    private fun toLocalDateTime(dateTime: OffsetDateTime?): LocalDateTime? = dateTime?.toLocalDateTime()
}
