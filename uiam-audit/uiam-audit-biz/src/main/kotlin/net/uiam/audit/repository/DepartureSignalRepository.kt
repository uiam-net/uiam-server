package net.uiam.audit.repository

import org.jooq.DSLContext
import org.jooq.Record
import org.springframework.stereotype.Repository
import net.uiam.audit.domain.entity.DepartureSignalEntity
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import net.uiam.db.tables.SecurityDepartureSignals
import java.time.LocalDate
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset

/**
 * 离职信号 Repository（employee-risk-profiling P16）。
 *
 * @author UIAM Team
 * @since 2026-09-11
 */
@Repository
open class DepartureSignalRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator
) {
    private val t = SecurityDepartureSignals.SECURITY_DEPARTURE_SIGNALS
    private val allFields = t.fields()

    open fun findByUuid(uuid: String): DepartureSignalEntity? =
        dsl.select(*allFields).from(t)
            .where(t.UUID.eq(uuid))
            .and(t.DELETED_AT.isNull)
            .limit(1)
            .fetchOne(::map)

    /** 生效信号（未软删）。窗口是否仍在期内由服务层按最后工作日+宽限期判定。 */
    open fun findByTenantAndMembership(tenantId: Long, membershipId: Long): DepartureSignalEntity? =
        dsl.select(*allFields).from(t)
            .where(t.TENANT_ID.eq(tenantId))
            .and(t.MEMBERSHIP_ID.eq(membershipId))
            .and(t.DELETED_AT.isNull)
            .limit(1)
            .fetchOne(::map)

    /** 登记或覆盖（每 (tenant, member) 一行） */
    open fun upsert(entity: DepartureSignalEntity): DepartureSignalEntity {
        val existing = findByTenantAndMembership(entity.tenantId, entity.membershipId)
        val now = OffsetDateTime.now()
        if (existing != null) {
            dsl.update(t)
                .set(t.LAST_WORKING_DATE, entity.lastWorkingDate)
                .set(t.SOURCE, entity.source)
                .set(t.NOTE, entity.note)
                .set(t.UPDATED_AT, toLocalDateTime(now))
                .where(t.ID.eq(existing.id))
                .execute()
            existing.lastWorkingDate = entity.lastWorkingDate
            existing.source = entity.source
            existing.note = entity.note
            existing.updatedAt = now
            return existing
        }
        if (entity.id == null) entity.id = snowflakeIdGenerator.nextId()
        if (entity.uuid.isNullOrBlank()) entity.uuid = UuidUtils.generateV7()
        if (entity.createdAt == null) entity.createdAt = now
        if (entity.updatedAt == null) entity.updatedAt = now
        dsl.insertInto(t)
            .set(t.ID, entity.id).set(t.UUID, entity.uuid)
            .set(t.TENANT_ID, entity.tenantId).set(t.SPACE_ID, entity.spaceId)
            .set(t.MEMBERSHIP_ID, entity.membershipId)
            .set(t.LAST_WORKING_DATE, entity.lastWorkingDate)
            .set(t.SOURCE, entity.source).set(t.NOTE, entity.note)
            .set(t.CREATED_AT, toLocalDateTime(entity.createdAt))
            .set(t.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .execute()
        return entity
    }

    /** 撤销监控（软删）。@return true = 有行被软删 */
    open fun softDeleteByTenantAndMembership(tenantId: Long, membershipId: Long): Boolean {
        val existing = findByTenantAndMembership(tenantId, membershipId) ?: return false
        val now = OffsetDateTime.now()
        dsl.update(t)
            .set(t.DELETED_AT, toLocalDateTime(now))
            .set(t.UPDATED_AT, toLocalDateTime(now))
            .where(t.ID.eq(existing.id))
            .execute()
        return true
    }

    private fun map(record: Record): DepartureSignalEntity = DepartureSignalEntity(
        id = record.get(t.ID),
        uuid = record.get(t.UUID),
        tenantId = record.get(t.TENANT_ID) ?: 0,
        spaceId = record.get(t.SPACE_ID) ?: 0,
        membershipId = record.get(t.MEMBERSHIP_ID) ?: 0,
        lastWorkingDate = record.get(t.LAST_WORKING_DATE),
        source = record.get(t.SOURCE) ?: "MANUAL",
        note = record.get(t.NOTE),
        createdAt = record.get(t.CREATED_AT)?.let(::toOffsetDateTime),
        updatedAt = record.get(t.UPDATED_AT)?.let(::toOffsetDateTime),
        deletedAt = record.get(t.DELETED_AT)?.let(::toOffsetDateTime)
    )

    private fun toOffsetDateTime(value: LocalDateTime?): OffsetDateTime? = value?.atOffset(ZoneOffset.UTC)
    private fun toLocalDateTime(value: OffsetDateTime?): LocalDateTime? = value?.toLocalDateTime()
}
