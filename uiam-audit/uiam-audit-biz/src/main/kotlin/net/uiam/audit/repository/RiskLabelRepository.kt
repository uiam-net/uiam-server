package net.uiam.audit.repository

import org.jooq.DSLContext
import org.jooq.Record
import org.springframework.stereotype.Repository
import net.uiam.audit.domain.entity.RiskLabelEntity
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import net.uiam.db.tables.SecurityRiskLabels
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset

/**
 * 成员风险标签 Repository（employee-risk-profiling P16）。
 *
 * 挂/摘语义：[upsertActive] 命中即刷新（新行插入 / 已有行激活+刷新证据），
 * [deactivate] 未命中自动摘除（active=false + cleared_at），
 * [syncRuleLabels] 一次性完成"命中挂、未命中摘"。
 *
 * @author UIAM Team
 * @since 2026-09-11
 */
@Repository
open class RiskLabelRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator
) {
    private val t = SecurityRiskLabels.SECURITY_RISK_LABELS
    private val allFields = t.fields()

    open fun findByUuid(uuid: String): RiskLabelEntity? =
        dsl.select(*allFields).from(t)
            .where(t.UUID.eq(uuid))
            .and(t.DELETED_AT.isNull)
            .limit(1)
            .fetchOne(::map)

    open fun findByTenantAndMembershipAndCode(
        tenantId: Long,
        membershipId: Long,
        labelCode: String
    ): RiskLabelEntity? =
        dsl.select(*allFields).from(t)
            .where(t.TENANT_ID.eq(tenantId))
            .and(t.MEMBERSHIP_ID.eq(membershipId))
            .and(t.LABEL_CODE.eq(labelCode))
            .and(t.DELETED_AT.isNull)
            .limit(1)
            .fetchOne(::map)

    /** 成员的生效标签（active=true，raised_at 降序） */
    open fun listActiveByMembership(tenantId: Long, membershipId: Long): List<RiskLabelEntity> =
        dsl.select(*allFields).from(t)
            .where(t.TENANT_ID.eq(tenantId))
            .and(t.MEMBERSHIP_ID.eq(membershipId))
            .and(t.ACTIVE.eq(true))
            .and(t.DELETED_AT.isNull)
            .orderBy(t.RAISED_AT.desc())
            .fetch(::map)

    /** 批量取成员生效标签（列表 enrich 用） */
    open fun listActiveByMembershipIds(
        tenantId: Long,
        membershipIds: Collection<Long>
    ): Map<Long, List<RiskLabelEntity>> {
        if (membershipIds.isEmpty()) {
            return emptyMap()
        }
        return dsl.select(*allFields).from(t)
            .where(t.TENANT_ID.eq(tenantId))
            .and(t.MEMBERSHIP_ID.`in`(membershipIds))
            .and(t.ACTIVE.eq(true))
            .and(t.DELETED_AT.isNull)
            .orderBy(t.RAISED_AT.desc())
            .fetch(::map)
            .groupBy { it.membershipId }
    }

    /**
     * 反查：租户内携带活跃标签的标签行（identity-nl-query P17）。
     *
     * [labelCode] 为 null 时取全部活跃标签；该表无租户哨兵，沿用既有查询的
     * 显式 TENANT_ID.eq 写法。按 raised_at 降序，供服务层去重成员并附标签列表。
     */
    open fun listActiveByLabelCode(tenantId: Long, labelCode: String? = null): List<RiskLabelEntity> {
        var condition = t.TENANT_ID.eq(tenantId)
            .and(t.ACTIVE.eq(true))
            .and(t.DELETED_AT.isNull)
        if (!labelCode.isNullOrBlank()) {
            condition = condition.and(t.LABEL_CODE.eq(labelCode))
        }
        return dsl.select(*allFields).from(t)
            .where(condition)
            .orderBy(t.RAISED_AT.desc())
            .fetch(::map)
    }

    /**
     * 命中挂标：存在则激活+刷新证据，不存在则插入。
     *
     * @return true = 本次调用造成 inactive→active 状态跃迁（供告警去重）
     */
    open fun upsertActive(entity: RiskLabelEntity): Boolean {
        val existing = findByTenantAndMembershipAndCode(entity.tenantId, entity.membershipId, entity.labelCode)
        val now = OffsetDateTime.now()
        if (existing != null) {
            val transition = !existing.active
            dsl.update(t)
                .set(t.ACTIVE, true)
                .set(t.RAISED_AT, toLocalDateTime(now))
                .set(t.CLEARED_AT, null as LocalDateTime?)
                .set(t.REASON, entity.reason)
                .set(t.EVIDENCE, entity.evidence)
                .set(t.EXPIRES_AT, toLocalDateTime(entity.expiresAt))
                .set(t.UPDATED_AT, toLocalDateTime(now))
                .where(t.ID.eq(existing.id))
                .execute()
            return transition
        }
        prepareForInsert(entity, now)
        dsl.insertInto(t)
            .set(t.ID, entity.id).set(t.UUID, entity.uuid)
            .set(t.TENANT_ID, entity.tenantId).set(t.SPACE_ID, entity.spaceId)
            .set(t.MEMBERSHIP_ID, entity.membershipId).set(t.USERNAME, entity.username)
            .set(t.LABEL_CODE, entity.labelCode).set(t.SOURCE, entity.source)
            .set(t.REASON, entity.reason).set(t.EVIDENCE, entity.evidence)
            .set(t.ACTIVE, entity.active)
            .set(t.RAISED_AT, toLocalDateTime(now))
            .set(t.EXPIRES_AT, toLocalDateTime(entity.expiresAt))
            .set(t.CREATED_AT, toLocalDateTime(now))
            .set(t.UPDATED_AT, toLocalDateTime(now))
            .execute()
        return true
    }

    /** 摘标：active=false + cleared_at=now。@return true = 本次调用造成 active→inactive 跃迁 */
    open fun deactivate(tenantId: Long, membershipId: Long, labelCode: String): Boolean {
        val existing = findByTenantAndMembershipAndCode(tenantId, membershipId, labelCode)
            ?: return false
        if (!existing.active) {
            return false
        }
        val now = OffsetDateTime.now()
        dsl.update(t)
            .set(t.ACTIVE, false)
            .set(t.CLEARED_AT, toLocalDateTime(now))
            .set(t.UPDATED_AT, toLocalDateTime(now))
            .where(t.ID.eq(existing.id))
            .execute()
        return true
    }

    private fun prepareForInsert(entity: RiskLabelEntity, now: OffsetDateTime) {
        if (entity.id == null) entity.id = snowflakeIdGenerator.nextId()
        if (entity.uuid.isNullOrBlank()) entity.uuid = UuidUtils.generateV7()
        if (entity.createdAt == null) entity.createdAt = now
        if (entity.updatedAt == null) entity.updatedAt = now
        if (entity.raisedAt == null) entity.raisedAt = now
    }

    private fun map(record: Record): RiskLabelEntity = RiskLabelEntity(
        id = record.get(t.ID),
        uuid = record.get(t.UUID),
        tenantId = record.get(t.TENANT_ID) ?: 0,
        spaceId = record.get(t.SPACE_ID) ?: 0,
        membershipId = record.get(t.MEMBERSHIP_ID) ?: 0,
        username = record.get(t.USERNAME),
        labelCode = record.get(t.LABEL_CODE) ?: "",
        source = record.get(t.SOURCE) ?: "RULE",
        reason = record.get(t.REASON),
        evidence = record.get(t.EVIDENCE),
        active = record.get(t.ACTIVE) ?: false,
        raisedAt = record.get(t.RAISED_AT)?.let(::toOffsetDateTime),
        clearedAt = record.get(t.CLEARED_AT)?.let(::toOffsetDateTime),
        expiresAt = record.get(t.EXPIRES_AT)?.let(::toOffsetDateTime),
        createdAt = record.get(t.CREATED_AT)?.let(::toOffsetDateTime),
        updatedAt = record.get(t.UPDATED_AT)?.let(::toOffsetDateTime),
        deletedAt = record.get(t.DELETED_AT)?.let(::toOffsetDateTime)
    )

    private fun toOffsetDateTime(value: LocalDateTime?): OffsetDateTime? = value?.atOffset(ZoneOffset.UTC)
    private fun toLocalDateTime(value: OffsetDateTime?): LocalDateTime? = value?.toLocalDateTime()
}
