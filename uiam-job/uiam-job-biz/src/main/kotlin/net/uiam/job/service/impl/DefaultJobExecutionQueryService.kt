package net.uiam.job.service.impl

import org.jooq.Condition
import org.jooq.impl.DSL
import org.springframework.stereotype.Service
import net.uiam.job.domain.resp.JobExecutionLogResp
import net.uiam.job.repository.JobExecutionLogRepository
import net.uiam.job.search.JobExecutionLogRsqlFilterAdapter
import net.uiam.job.service.IJobExecutionQueryService
import tech.zhenbei.unilibs.rest.pagination.PageResult
import java.time.ZoneOffset

/**
 * 执行历史查询服务（只读）。默认排序 begin_at DESC + 同毫秒 id DESC tie-break。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
@Service
open class DefaultJobExecutionQueryService(
    private val executionLogRepository: JobExecutionLogRepository
) : IJobExecutionQueryService {

    override fun pageByFilter(filter: String?, q: String?, sort: String?, pageNum: Long, pageSize: Long): PageResult<JobExecutionLogResp> {
        val parts = listOfNotNull(
            JobExecutionLogRsqlFilterAdapter.parse(filter),
            JobExecutionLogRsqlFilterAdapter.keyword(q),
        )
        val condition = if (parts.isEmpty()) DSL.noCondition() else DSL.and(parts)

        val rows = executionLogRepository.page(
            condition,
            JobExecutionLogRsqlFilterAdapter.sort(sort),
            pageNum,
            pageSize,
        )
        return PageResult(rows.data.map(::toResp), rows.pagination)
    }

    private fun toResp(row: JobExecutionLogRepository.JobExecutionLogRow): JobExecutionLogResp =
        JobExecutionLogResp(
            uuid = row.uuid,
            handlerName = row.handlerName,
            handlerParam = row.handlerParam,
            executeIndex = row.executeIndex,
            beginAt = row.beginAt.atOffset(ZoneOffset.UTC),
            endAt = row.endAt?.atOffset(ZoneOffset.UTC),
            durationMs = row.durationMs,
            success = row.success,
            result = row.result,
            triggerSource = row.triggerSource,
            triggeredBy = row.triggeredBy,
            requestUuid = row.requestUuid,
            bizRef = row.bizRef,
            instanceUuid = row.instanceUuid,
        )
}
