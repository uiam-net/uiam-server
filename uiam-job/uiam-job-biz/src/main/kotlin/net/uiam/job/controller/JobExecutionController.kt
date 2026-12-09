package net.uiam.job.controller

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.Parameter
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController
import net.uiam.job.domain.resp.JobExecutionLogResp
import net.uiam.job.service.IJobExecutionQueryService
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.jooq.extension.PageRequests

/**
 * 任务中心-执行历史（只读；平台级数据，sysv1 登录态即可）。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
@Tag(name = "任务中心-执行历史", description = "任务执行历史只读查询（手动与定时同源同表）")
@RestController
@RequestMapping("/sysv1/jobs/executions")
class JobExecutionController(
    private val jobExecutionQueryService: IJobExecutionQueryService,
) {

    /** 分页查询（默认 begin_at DESC + 同毫秒 id DESC；手动触发的精确轮询用 filter request_uuid==xxx） */
    @GetMapping
    @Operation(summary = "分页查询执行历史", description = "五参数标准；filter RSQL 白名单：" +
        "handler_name/success/execute_index/begin_at/end_at/trigger_source/triggered_by/request_uuid/instance_uuid/biz_ref；" +
        "console 手动触发轮询：filter=request_uuid=={uuid}")
    fun page(
        @Parameter(description = "关键词（handler_name/handler_param/result 包含）") @RequestParam(required = false) q: String?,
        @Parameter(description = "RSQL 过滤（AND 子集）") @RequestParam(required = false) filter: String?,
        @Parameter(description = "排序，如 -begin_at") @RequestParam(required = false) sort: String?,
        @Parameter(description = "页码（1-based）") @RequestParam(required = false) page: Long?,
        @Parameter(description = "每页大小（默认 20，上限 100）") @RequestParam(required = false) size: Long?,
    ): PageResult<JobExecutionLogResp> =
        jobExecutionQueryService.pageByFilter(filter, q, sort, PageRequests.clampPage(page), PageRequests.clampSize(size))
}
