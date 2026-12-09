package net.uiam.job.repository

import org.jooq.Condition
import org.jooq.DSLContext
import org.jooq.Record
import org.jooq.SortField
import org.jooq.impl.DSL
import org.springframework.stereotype.Repository
import net.uiam.db.tables.JobExecutionLogs
import net.uiam.db.tables.JobExecutionLogsArchive
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import tech.zhenbei.unilibs.jooq.extension.pageSelect
import java.time.LocalDateTime

/**
 * 执行历史 Repository（job-center）。
 *
 * 历史正本 + 归档镜像搬运（insertInto-select 同库单事务搬批）。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
@Repository
open class JobExecutionLogRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator
) {

    private val t = JobExecutionLogs.JOB_EXECUTION_LOGS
    private val archive = JobExecutionLogsArchive.JOB_EXECUTION_LOGS_ARCHIVE

    data class JobExecutionLogRow(
        val id: Long,
        val uuid: String,
        val handlerName: String,
        val handlerParam: String?,
        val executeIndex: Int,
        val beginAt: LocalDateTime,
        val endAt: LocalDateTime?,
        val durationMs: Long?,
        val success: Boolean,
        val result: String?,
        val triggerSource: String,
        val triggeredBy: String?,
        val requestUuid: String?,
        val bizRef: String?,
        val instanceUuid: String?,
    )

    private val allFields = arrayOf(
        t.ID, t.UUID, t.HANDLER_NAME, t.HANDLER_PARAM, t.EXECUTE_INDEX,
        t.BEGIN_AT, t.END_AT, t.DURATION_MS, t.SUCCESS, t.RESULT,
        t.TRIGGER_SOURCE, t.TRIGGERED_BY, t.REQUEST_UUID, t.BIZ_REF, t.INSTANCE_UUID,
    )

    private fun mapRow(record: Record): JobExecutionLogRow = JobExecutionLogRow(
        id = record.get(t.ID) ?: 0L,
        uuid = record.get(t.UUID) ?: "",
        handlerName = record.get(t.HANDLER_NAME) ?: "",
        handlerParam = record.get(t.HANDLER_PARAM),
        executeIndex = record.get(t.EXECUTE_INDEX) ?: 1,
        beginAt = record.get(t.BEGIN_AT) ?: LocalDateTime.now(),
        endAt = record.get(t.END_AT),
        durationMs = record.get(t.DURATION_MS),
        success = record.get(t.SUCCESS) ?: false,
        result = record.get(t.RESULT),
        triggerSource = record.get(t.TRIGGER_SOURCE) ?: "scheduled",
        triggeredBy = record.get(t.TRIGGERED_BY),
        requestUuid = record.get(t.REQUEST_UUID),
        bizRef = record.get(t.BIZ_REF),
        instanceUuid = record.get(t.INSTANCE_UUID),
    )

    /** 同步 INSERT 回传真实 id（执行历史不丢优先于异步）；success 落插入态 false */
    open fun insert(
        handlerName: String,
        handlerParam: String?,
        executeIndex: Int,
        beginAt: LocalDateTime,
        triggerSource: String,
        triggeredBy: String?,
        requestUuid: String?,
        bizRef: String?,
        instanceUuid: String?,
    ): Long {
        val id = snowflakeIdGenerator.nextId()
        dsl.insertInto(t)
            .set(t.ID, id)
            .set(t.UUID, UuidUtils.generateV7())
            .set(t.HANDLER_NAME, handlerName)
            .set(t.HANDLER_PARAM, handlerParam)
            .set(t.EXECUTE_INDEX, executeIndex)
            .set(t.BEGIN_AT, beginAt)
            .set(t.SUCCESS, false)
            .set(t.TRIGGER_SOURCE, triggerSource)
            .set(t.TRIGGERED_BY, triggeredBy)
            .set(t.REQUEST_UUID, requestUuid)
            .set(t.BIZ_REF, bizRef)
            .set(t.INSTANCE_UUID, instanceUuid)
            .execute()
        return id
    }

    open fun findById(id: Long): JobExecutionLogRow? =
        dsl.select(*allFields).from(t).where(t.ID.eq(id)).fetchOne(::mapRow)

    open fun findByUuid(uuid: String): JobExecutionLogRow? =
        dsl.select(*allFields).from(t).where(t.UUID.eq(uuid)).fetchOne(::mapRow)

    /** 终值回写（result 为 null 也显式落 NULL——不走 null 跳过语义） */
    open fun updateResult(
        id: Long,
        endAt: LocalDateTime,
        durationMs: Long,
        success: Boolean,
        result: String?,
    ): Int =
        dsl.update(t)
            .set(t.END_AT, endAt)
            .set(t.DURATION_MS, durationMs)
            .set(t.SUCCESS, success)
            .set(t.RESULT, result)
            .where(t.ID.eq(id))
            .execute()

    open fun page(
        extraCondition: Condition?,
        orderBy: List<SortField<*>>,
        pageNum: Long,
        pageSize: Long,
    ): PageResult<JobExecutionLogRow> {
        val condition = extraCondition ?: DSL.noCondition()
        return dsl.pageSelect(t, condition, orderBy, pageNum, pageSize, ::mapRow, *allFields)
    }

    /**
     * 各 handler 的最近一次执行（console 定义列表投影）。
     * 雪花 id 单调递增，max(id) 即最新一次（等价 begin_at DESC + id DESC tie-break）。
     */
    open fun findLatestByHandlerNames(handlerNames: Collection<String>): Map<String, JobExecutionLogRow> {
        if (handlerNames.isEmpty()) {
            return emptyMap()
        }
        val latestIds = dsl.select(DSL.max(t.ID)).from(t)
            .where(t.HANDLER_NAME.`in`(handlerNames))
            .groupBy(t.HANDLER_NAME)
        return dsl.select(*allFields).from(t)
            .where(t.ID.`in`(latestIds))
            .fetch(::mapRow)
            .associateBy { it.handlerName }
    }

    // ================================ 归档搬运 ================================

    /** 保留期外已结束行的 id（begin_at 升序搬批；在途行被 end_at IS NOT NULL 挡住） */
    open fun findArchivableIds(cutoff: LocalDateTime, limit: Int): List<Long> =
        dsl.select(t.ID).from(t)
            .where(t.END_AT.isNotNull.and(t.END_AT.lt(cutoff)))
            .orderBy(t.BEGIN_AT.asc())
            .limit(limit)
            .fetch { it.value1() }

    /** 镜像搬入归档表（同 id 集原样 17 列 + archived_at/archive_batch）；返回搬入行数 */
    open fun archiveBatch(ids: List<Long>, batchNo: Long, archivedAt: LocalDateTime): Int =
        dsl.insertInto(archive)
            .columns(
                archive.ID, archive.UUID, archive.HANDLER_NAME, archive.HANDLER_PARAM,
                archive.EXECUTE_INDEX, archive.BEGIN_AT, archive.END_AT, archive.DURATION_MS,
                archive.SUCCESS, archive.RESULT, archive.TRIGGER_SOURCE, archive.TRIGGERED_BY,
                archive.REQUEST_UUID, archive.BIZ_REF, archive.INSTANCE_UUID,
                archive.ARCHIVED_AT, archive.ARCHIVE_BATCH,
            )
            .select(
                dsl.select(
                    t.ID, t.UUID, t.HANDLER_NAME, t.HANDLER_PARAM,
                    t.EXECUTE_INDEX, t.BEGIN_AT, t.END_AT, t.DURATION_MS,
                    t.SUCCESS, t.RESULT, t.TRIGGER_SOURCE, t.TRIGGERED_BY,
                    t.REQUEST_UUID, t.BIZ_REF, t.INSTANCE_UUID,
                    DSL.`val`(archivedAt), DSL.`val`(batchNo),
                ).from(t).where(t.ID.`in`(ids))
            )
            .execute()

    open fun deleteByIds(ids: List<Long>): Int =
        dsl.deleteFrom(t).where(t.ID.`in`(ids)).execute()
}
