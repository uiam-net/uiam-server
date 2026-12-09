package net.uiam.audit.repository

import org.jooq.Condition
import org.jooq.DSLContext
import org.jooq.Record
import org.jooq.SortField
import org.springframework.stereotype.Repository
import net.uiam.audit.domain.entity.RiskProfileEntity
import net.uiam.core.repository.andTenantIdIfScoped
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import tech.zhenbei.unilibs.jooq.extension.pageSelect
import net.uiam.db.tables.SecurityRiskProfiles
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset

/**
 * 成员风险画像 Repository（employee-risk-profiling P16）。
 *
 * 基线谓词：uuid/成员定位查询走 [andTenantIdIfScoped]（上下文租户优先），
 * 分页基线 tenant_id 由服务层显式传入（与 SecurityAlertRepository.pageByFilter 同款）。
 *
 * @author UIAM Team
 * @since 2026-09-11
 */
@Repository
open class RiskProfileRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator
) {
    private val t = SecurityRiskProfiles.SECURITY_RISK_PROFILES
    private val allFields = t.fields()

    open fun findByUuid(uuid: String): RiskProfileEntity? =
        dsl.select(*allFields).from(t)
            .where(t.UUID.eq(uuid).andTenantIdIfScoped(t))
            .and(t.DELETED_AT.isNull)
            .limit(1)
            .fetchOne(::map)

    open fun findByTenantAndMembership(tenantId: Long, membershipId: Long): RiskProfileEntity? =
        dsl.select(*allFields).from(t)
            .where(t.TENANT_ID.eq(tenantId))
            .and(t.MEMBERSHIP_ID.eq(membershipId))
            .and(t.DELETED_AT.isNull)
            .limit(1)
            .fetchOne(::map)

    /**
     * 分页查询（统一查询标准）。基线租户谓词只在仓储层强制，
     * [extraCondition] 来自 RiskProfileRsqlFilterAdapter（白名单编译）。
     */
    open fun pageByFilter(
        tenantId: Long,
        extraCondition: Condition?,
        orderBy: List<SortField<*>>,
        pageNum: Long,
        pageSize: Long
    ): PageResult<RiskProfileEntity> {
        var condition: Condition = t.TENANT_ID.eq(tenantId).and(t.DELETED_AT.isNull)
        extraCondition?.let { condition = condition.and(it) }
        return dsl.pageSelect(t, condition, orderBy, pageNum, pageSize, ::map, *allFields)
    }

    /** 批量按成员取画像（列表 enrich 用） */
    open fun listByMembershipIds(tenantId: Long, membershipIds: Collection<Long>): List<RiskProfileEntity> {
        if (membershipIds.isEmpty()) {
            return emptyList()
        }
        return dsl.select(*allFields).from(t)
            .where(t.TENANT_ID.eq(tenantId))
            .and(t.MEMBERSHIP_ID.`in`(membershipIds))
            .and(t.DELETED_AT.isNull)
            .fetch(::map)
    }

    /**
     * 平台级游标分批扫描（定期重算 Job 用，跨租户：租户语义在下游服务按行内
     * tenant_id 显式传递）。按 id 升序、id > afterId 翻批，天然兼容软删与新增。
     */
    open fun listBatch(afterId: Long, limit: Int): List<RiskProfileEntity> =
        dsl.select(*allFields).from(t)
            .where(t.ID.gt(afterId))
            .and(t.DELETED_AT.isNull)
            .orderBy(t.ID.asc())
            .limit(limit)
            .fetch(::map)

    open fun insert(entity: RiskProfileEntity): Int {
        prepareForWrite(entity)
        if (entity.createdAt == null) entity.createdAt = OffsetDateTime.now()
        return dsl.insertInto(t)
            .set(t.ID, entity.id).set(t.UUID, entity.uuid)
            .set(t.TENANT_ID, entity.tenantId).set(t.SPACE_ID, entity.spaceId)
            .set(t.MEMBERSHIP_ID, entity.membershipId).set(t.USERNAME, entity.username)
            .set(t.CURRENT_SCORE, entity.currentScore).set(t.RISK_LEVEL, entity.riskLevel)
            .set(t.SIGNALS, entity.signals)
            .set(t.LAST_EVENT_AT, toLocalDateTime(entity.lastEventAt))
            .set(t.COMPUTED_AT, toLocalDateTime(entity.computedAt))
            .set(t.CREATED_AT, toLocalDateTime(entity.createdAt))
            .set(t.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .execute()
    }

    open fun update(entity: RiskProfileEntity): Int {
        prepareForWrite(entity)
        return dsl.update(t)
            .set(t.USERNAME, entity.username)
            .set(t.CURRENT_SCORE, entity.currentScore).set(t.RISK_LEVEL, entity.riskLevel)
            .set(t.SIGNALS, entity.signals)
            .set(t.LAST_EVENT_AT, toLocalDateTime(entity.lastEventAt))
            .set(t.COMPUTED_AT, toLocalDateTime(entity.computedAt))
            .set(t.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .where(t.ID.eq(entity.id))
            .execute()
    }

    private fun prepareForWrite(entity: RiskProfileEntity) {
        if (entity.id == null) entity.id = snowflakeIdGenerator.nextId()
        if (entity.uuid.isNullOrBlank()) entity.uuid = UuidUtils.generateV7()
        if (entity.updatedAt == null) entity.updatedAt = OffsetDateTime.now()
    }

    private fun map(record: Record): RiskProfileEntity = RiskProfileEntity(
        id = record.get(t.ID),
        uuid = record.get(t.UUID),
        tenantId = record.get(t.TENANT_ID) ?: 0,
        spaceId = record.get(t.SPACE_ID) ?: 0,
        membershipId = record.get(t.MEMBERSHIP_ID) ?: 0,
        username = record.get(t.USERNAME),
        currentScore = record.get(t.CURRENT_SCORE) ?: 0,
        riskLevel = record.get(t.RISK_LEVEL) ?: "LOW",
        signals = record.get(t.SIGNALS),
        lastEventAt = record.get(t.LAST_EVENT_AT)?.let(::toOffsetDateTime),
        computedAt = record.get(t.COMPUTED_AT)?.let(::toOffsetDateTime),
        createdAt = record.get(t.CREATED_AT)?.let(::toOffsetDateTime),
        updatedAt = record.get(t.UPDATED_AT)?.let(::toOffsetDateTime),
        deletedAt = record.get(t.DELETED_AT)?.let(::toOffsetDateTime)
    )

    private fun toOffsetDateTime(value: LocalDateTime?): OffsetDateTime? = value?.atOffset(ZoneOffset.UTC)
    private fun toLocalDateTime(value: OffsetDateTime?): LocalDateTime? = value?.toLocalDateTime()
}
