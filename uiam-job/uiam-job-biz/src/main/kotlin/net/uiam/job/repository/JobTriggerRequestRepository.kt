package net.uiam.job.repository

import org.jooq.DSLContext
import org.jooq.Record
import org.springframework.stereotype.Repository
import net.uiam.db.tables.JobTriggerRequests
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import java.time.LocalDateTime

/**
 * 手动触发请求通道 Repository（job-center）。
 *
 * 行保留作审计（谁在几点点的），不删；reconciler 每轮限批消费。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
@Repository
open class JobTriggerRequestRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator
) {

    private val t = JobTriggerRequests.JOB_TRIGGER_REQUESTS

    data class JobTriggerRequestRow(
        val id: Long,
        val uuid: String,
        val handlerName: String,
        val paramOverride: String?,
        val requestedBy: String,
        val requestedAt: LocalDateTime,
        val pickedAt: LocalDateTime?,
        val status: String,
        val failReason: String?,
    )

    private val allFields = arrayOf(
        t.ID, t.UUID, t.HANDLER_NAME, t.PARAM_OVERRIDE, t.REQUESTED_BY,
        t.REQUESTED_AT, t.PICKED_AT, t.STATUS, t.FAIL_REASON,
    )

    private fun mapRow(record: Record): JobTriggerRequestRow = JobTriggerRequestRow(
        id = record.get(t.ID) ?: 0L,
        uuid = record.get(t.UUID) ?: "",
        handlerName = record.get(t.HANDLER_NAME) ?: "",
        paramOverride = record.get(t.PARAM_OVERRIDE),
        requestedBy = record.get(t.REQUESTED_BY) ?: "",
        requestedAt = record.get(t.REQUESTED_AT) ?: LocalDateTime.now(),
        pickedAt = record.get(t.PICKED_AT),
        status = record.get(t.STATUS) ?: "pending",
        failReason = record.get(t.FAIL_REASON),
    )

    open fun insert(
        handlerName: String,
        paramOverride: String?,
        requestedBy: String,
        requestedAt: LocalDateTime,
    ): JobTriggerRequestRow {
        val id = snowflakeIdGenerator.nextId()
        val uuid = UuidUtils.generateV7()
        dsl.insertInto(t)
            .set(t.ID, id)
            .set(t.UUID, uuid)
            .set(t.HANDLER_NAME, handlerName)
            .set(t.PARAM_OVERRIDE, paramOverride)
            .set(t.REQUESTED_BY, requestedBy)
            .set(t.REQUESTED_AT, requestedAt)
            .set(t.STATUS, "pending")
            .execute()
        return JobTriggerRequestRow(
            id = id, uuid = uuid, handlerName = handlerName,
            paramOverride = paramOverride, requestedBy = requestedBy,
            requestedAt = requestedAt, pickedAt = null, status = "pending", failReason = null,
        )
    }

    /** 待消费行（requested_at 升序 FIFO，限批防单轮过载） */
    open fun findPending(limit: Int): List<JobTriggerRequestRow> =
        dsl.select(*allFields).from(t)
            .where(t.STATUS.eq("pending"))
            .orderBy(t.REQUESTED_AT.asc())
            .limit(limit)
            .fetch(::mapRow)

    open fun markDone(id: Long, pickedAt: LocalDateTime): Int =
        dsl.update(t)
            .set(t.STATUS, "done")
            .set(t.PICKED_AT, pickedAt)
            .where(t.ID.eq(id))
            .execute()

    open fun markFailed(id: Long, reason: String, pickedAt: LocalDateTime): Int =
        dsl.update(t)
            .set(t.STATUS, "failed")
            .set(t.FAIL_REASON, reason.take(500))
            .set(t.PICKED_AT, pickedAt)
            .where(t.ID.eq(id))
            .execute()
}
