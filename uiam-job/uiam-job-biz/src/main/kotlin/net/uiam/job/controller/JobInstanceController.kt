package net.uiam.job.controller

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.Parameter
import io.swagger.v3.oas.annotations.tags.Tag
import jakarta.validation.Valid
import org.slf4j.LoggerFactory
import org.springframework.http.HttpStatus
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.ResponseStatus
import org.springframework.web.bind.annotation.RestController
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.util.SecurityUtils
import net.uiam.job.domain.req.InstanceExecutionUpdate
import net.uiam.job.domain.resp.JobInstanceResp
import net.uiam.job.service.IJobInstanceService
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.jooq.extension.PageRequests

/**
 * 任务中心-实例（中心工单统一家：查询/进度回写/生命周期动词）。
 *
 * 通用实例创建不开 REST 端点（创建经触发或域 API，同款形态）；
 * cancel/pause/resume 按 kind 路由域适配器，受理即 202。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
@Tag(name = "任务中心-实例", description = "任务实例（工单）查询与生命周期管理")
@RestController
@RequestMapping("/sysv1/job-instances")
class JobInstanceController(
    private val jobInstanceService: IJobInstanceService,
) {

    private val logger = LoggerFactory.getLogger(javaClass)

    @GetMapping
    @Operation(summary = "分页查询任务实例", description = "五参数标准；filter RSQL 白名单：" +
        "kind/handler_name/status/domain_status/biz_ref/trigger_source/begin_at/end_at/created_at")
    fun page(
        @Parameter(description = "关键词（kind/biz_ref/message 包含）") @RequestParam(required = false) q: String?,
        @Parameter(description = "RSQL 过滤（AND 子集）") @RequestParam(required = false) filter: String?,
        @Parameter(description = "排序，如 -created_at") @RequestParam(required = false) sort: String?,
        @Parameter(description = "页码（1-based）") @RequestParam(required = false) page: Long?,
        @Parameter(description = "每页大小（默认 20，上限 100）") @RequestParam(required = false) size: Long?,
    ): PageResult<JobInstanceResp> =
        jobInstanceService.pageByFilter(filter, q, sort, PageRequests.clampPage(page), PageRequests.clampSize(size))

    @GetMapping("/{uuid}")
    @Operation(summary = "实例详情")
    fun get(@Parameter(description = "实例 UUID") @PathVariable uuid: String): JobInstanceResp =
        jobInstanceService.get(uuid)

    /** 域执行器进度回写（受信通道；终态盖 end_at、failed 转移触发告警） */
    @PostMapping("/{uuid}/execution")
    @RequiresPermission(value = ["system:job:update"])
    @Operation(summary = "回写实例执行进度", description = "域执行器上报（PATCH 语义）；running 惰性盖 begin_at、" +
        "终态盖 end_at；终态行再改 status → 400")
    fun updateExecution(
        @Parameter(description = "实例 UUID") @PathVariable uuid: String,
        @Valid @RequestBody update: InstanceExecutionUpdate,
    ) {
        logger.info("回写实例执行进度: uuid={} status={}", uuid, update.status)
        jobInstanceService.updateExecution(uuid, update)
    }

    @PostMapping("/{uuid}/cancel")
    @ResponseStatus(HttpStatus.ACCEPTED)
    @RequiresPermission(value = ["system:job:update"])
    @Operation(summary = "取消实例", description = "受理即 202；按 kind 路由域适配器，无适配器/不支持 → 400")
    fun cancel(@Parameter(description = "实例 UUID") @PathVariable uuid: String) {
        logger.info("取消任务实例: uuid={}", uuid)
        jobInstanceService.cancel(uuid, currentOperator())
    }

    @PostMapping("/{uuid}/pause")
    @ResponseStatus(HttpStatus.ACCEPTED)
    @RequiresPermission(value = ["system:job:update"])
    @Operation(summary = "暂停实例", description = "受理即 202；按 kind 路由域适配器")
    fun pause(@Parameter(description = "实例 UUID") @PathVariable uuid: String) {
        logger.info("暂停任务实例: uuid={}", uuid)
        jobInstanceService.pause(uuid, currentOperator())
    }

    @PostMapping("/{uuid}/resume")
    @ResponseStatus(HttpStatus.ACCEPTED)
    @RequiresPermission(value = ["system:job:update"])
    @Operation(summary = "恢复实例", description = "受理即 202；按 kind 路由域适配器")
    fun resume(@Parameter(description = "实例 UUID") @PathVariable uuid: String) {
        logger.info("恢复任务实例: uuid={}", uuid)
        jobInstanceService.resume(uuid, currentOperator())
    }

    private fun currentOperator(): String =
        SecurityUtils.getCurrentUsername()
            ?: throwError(ErrorCodeEnum.AUTHENTICATION_FAILED, "缺少会话，无法识别操作人")
}
