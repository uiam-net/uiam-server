package net.uiam.job.service

import net.uiam.job.domain.resp.JobExecutionLogResp
import tech.zhenbei.unilibs.rest.pagination.PageResult

/**
 * 执行历史查询服务（只读；q/filter/sort 五参数标准，默认 begin_at DESC + id DESC tie-break）。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
interface IJobExecutionQueryService {

    fun pageByFilter(filter: String?, q: String?, sort: String?, pageNum: Long, pageSize: Long): PageResult<JobExecutionLogResp>
}
