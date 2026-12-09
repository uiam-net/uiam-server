package net.uiam.audit.repository

import net.uiam.audit.domain.entity.SecurityAlertEntity
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.jooq.extension.pageSelect
import org.jooq.Condition
import org.jooq.DSLContext
import org.jooq.Record
import org.springframework.stereotype.Repository
import net.uiam.db.tables.SecurityAlerts
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset

/**
 * 安全告警 Repository
 *
 * @author UIAM Team
 */
@Repository
open class SecurityAlertRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator
) {
    private val t = SecurityAlerts.SECURITY_ALERTS

    private val allFields = arrayOf(
        t.ID, t.UUID, t.TENANT_ID, t.SPACE_ID, t.ALERT_TYPE, t.SEVERITY,
        t.IDENTITY_ID, t.USERNAME, t.CLIENT_IP, t.LOCATION, t.USER_AGENT, t.DEVICE_ID,
        t.DETAIL, t.STATUS, t.HANDLED_BY, t.HANDLED_AT, t.HANDLE_NOTE, t.OCCURRED_AT, t.CREATED_AT
    )

    open fun findById(id: Long): SecurityAlertEntity? =
        dsl.select(*allFields).from(t).where(t.ID.eq(id)).fetchOne(::map)

    open fun findByUuid(uuid: String): SecurityAlertEntity? =
        dsl.select(*allFields).from(t).where(t.UUID.eq(uuid)).fetchOne(::map)

    /**
     * 按租户基线 + RSQL 附加条件分页（统一查询标准）。
     *
     * 基线谓词只在仓储层：tenant_id 来自会话（0 = 系统级），不由查询语言表达；
     * [extraCondition] 来自 [net.uiam.audit.search.SecurityAlertRsqlFilterAdapter]。
     */
    open fun pageByFilter(
        tenantId: Long,
        extraCondition: Condition?,
        orderBy: List<org.jooq.SortField<*>>,
        pageNum: Long,
        pageSize: Long
    ): PageResult<SecurityAlertEntity> {
        var condition: Condition = t.TENANT_ID.eq(tenantId)
        extraCondition?.let { condition = condition.and(it) }
        return dsl.pageSelect(t, condition, orderBy, pageNum, pageSize, ::map, *allFields)
    }

    /** 统计各状态告警数（用于看板） */
    open fun countByStatus(tenantId: Long): Map<String, Int> {
        val result = mutableMapOf("open" to 0, "investigating" to 0, "resolved" to 0, "ignored" to 0)
        dsl.select(t.STATUS, org.jooq.impl.DSL.count()).from(t)
            .where(t.TENANT_ID.eq(tenantId))
            .groupBy(t.STATUS)
            .fetch { rec ->
                val st = rec.get(0, String::class.java) ?: "open"
                val cnt = rec.get(1, Int::class.java) ?: 0
                result[st] = cnt
            }
        return result
    }

    /** 窗口内按级别分组告警数（security-digest P5；缺省级别补 0） */
    open fun countBySeveritySince(tenantId: Long, since: OffsetDateTime): Map<String, Int> {
        val result = mutableMapOf("critical" to 0, "high" to 0, "medium" to 0, "low" to 0)
        dsl.select(t.SEVERITY, org.jooq.impl.DSL.count()).from(t)
            .where(t.TENANT_ID.eq(tenantId).and(t.OCCURRED_AT.ge(toLocalDateTime(since))))
            .groupBy(t.SEVERITY)
            .fetch { rec ->
                val sev = rec.get(0, String::class.java) ?: "medium"
                result[sev] = rec.get(1, Int::class.java) ?: 0
            }
        return result
    }

    /** 窗口内按状态分组告警数（security-digest P5；缺省状态补 0，open=未处置） */
    open fun countByStatusSince(tenantId: Long, since: OffsetDateTime): Map<String, Int> {
        val result = mutableMapOf("open" to 0, "investigating" to 0, "resolved" to 0, "ignored" to 0)
        dsl.select(t.STATUS, org.jooq.impl.DSL.count()).from(t)
            .where(t.TENANT_ID.eq(tenantId).and(t.OCCURRED_AT.ge(toLocalDateTime(since))))
            .groupBy(t.STATUS)
            .fetch { rec ->
                val st = rec.get(0, String::class.java) ?: "open"
                result[st] = rec.get(1, Int::class.java) ?: 0
            }
        return result
    }

    /** 窗口内最近告警（occurred_at 降序，供摘要取事实） */
    open fun listRecentSince(tenantId: Long, since: OffsetDateTime, limit: Int): List<SecurityAlertEntity> {
        return dsl.select(*allFields).from(t)
            .where(t.TENANT_ID.eq(tenantId).and(t.OCCURRED_AT.ge(toLocalDateTime(since))))
            .orderBy(t.OCCURRED_AT.desc())
            .limit(limit)
            .fetch(::map)
    }

    open fun insert(entity: SecurityAlertEntity): Int {
        if (entity.id == null) entity.id = snowflakeIdGenerator.nextId()
        if (entity.uuid.isNullOrBlank()) entity.uuid = UuidUtils.generateV7()
        if (entity.createdAt == null) entity.createdAt = OffsetDateTime.now()
        return dsl.insertInto(t)
            .set(t.ID, entity.id).set(t.UUID, entity.uuid)
            .set(t.TENANT_ID, entity.tenantId).set(t.SPACE_ID, entity.spaceId)
            .set(t.ALERT_TYPE, entity.alertType).set(t.SEVERITY, entity.severity)
            .set(t.IDENTITY_ID, entity.identityId).set(t.USERNAME, entity.username)
            .set(t.CLIENT_IP, entity.clientIp).set(t.LOCATION, entity.location)
            .set(t.USER_AGENT, entity.userAgent).set(t.DEVICE_ID, entity.deviceId)
            .set(t.DETAIL, entity.detail).set(t.STATUS, entity.status)
            .set(t.HANDLED_BY, entity.handledBy).set(t.HANDLED_AT, toLocalDateTime(entity.handledAt))
            .set(t.HANDLE_NOTE, entity.handleNote)
            .set(t.OCCURRED_AT, toLocalDateTime(entity.occurredAt))
            .set(t.CREATED_AT, toLocalDateTime(entity.createdAt))
            .execute()
    }

    /** 处置告警：更新状态 + 处置人 + 备注 */
    open fun handle(id: Long, status: String, handledBy: String?, handleNote: String?): Int {
        return dsl.update(t)
            .set(t.STATUS, status)
            .set(t.HANDLED_BY, handledBy)
            .set(t.HANDLED_AT, LocalDateTime.now())
            .set(t.HANDLE_NOTE, handleNote)
            .where(t.ID.eq(id))
            .execute()
    }

    private fun map(record: Record): SecurityAlertEntity = SecurityAlertEntity(
        id = record.get(t.ID), uuid = record.get(t.UUID),
        tenantId = record.get(t.TENANT_ID), spaceId = record.get(t.SPACE_ID) ?: 0,
        alertType = record.get(t.ALERT_TYPE), severity = record.get(t.SEVERITY) ?: "medium",
        identityId = record.get(t.IDENTITY_ID), username = record.get(t.USERNAME),
        clientIp = record.get(t.CLIENT_IP), location = record.get(t.LOCATION),
        userAgent = record.get(t.USER_AGENT), deviceId = record.get(t.DEVICE_ID),
        detail = record.get(t.DETAIL), status = record.get(t.STATUS) ?: "open",
        handledBy = record.get(t.HANDLED_BY), handledAt = record.get(t.HANDLED_AT)?.let(::toOffsetDateTime),
        handleNote = record.get(t.HANDLE_NOTE),
        occurredAt = record.get(t.OCCURRED_AT)?.let(::toOffsetDateTime),
        createdAt = record.get(t.CREATED_AT)?.let(::toOffsetDateTime)
    )

    private fun toOffsetDateTime(value: LocalDateTime): OffsetDateTime = value.atOffset(ZoneOffset.UTC)
    private fun toLocalDateTime(value: OffsetDateTime?): LocalDateTime? = value?.toLocalDateTime()
}
