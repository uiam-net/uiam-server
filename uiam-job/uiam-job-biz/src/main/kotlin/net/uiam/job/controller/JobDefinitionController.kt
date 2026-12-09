package net.uiam.job.controller

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.Parameter
import io.swagger.v3.oas.annotations.tags.Tag
import jakarta.validation.Valid
import org.slf4j.LoggerFactory
import org.springframework.http.HttpStatus
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PatchMapping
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
import net.uiam.job.domain.req.JobDefinitionCreateReq
import net.uiam.job.domain.req.JobDefinitionUpdateReq
import net.uiam.job.domain.req.JobTriggerReq
import net.uiam.job.domain.resp.JobDefinitionResp
import net.uiam.job.domain.resp.JobHandlerCatalogItemResp
import net.uiam.job.domain.resp.JobHandlerCatalogResp
import net.uiam.job.domain.resp.JobTriggerResp
import net.uiam.job.service.IJobAdminService
import net.uiam.job.service.IJobTriggerService
import net.uiam.job.service.JobHandlerCatalogService
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.jooq.extension.PageRequests

/**
 * 任务中心-定义管理（sysv1 系统管理面；平台级任务，非租户资源）。
 *
 * 读端点登录态即可（sysv1 过滤链保证），写端点挂 system:job:* 权限码。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
@Tag(name = "任务中心-定义", description = "平台任务定义：cron/启停/参数管理与手动触发")
@RestController
@RequestMapping("/sysv1/jobs")
class JobDefinitionController(
    private val jobAdminService: IJobAdminService,
    private val jobTriggerService: IJobTriggerService,
    private val jobHandlerCatalogService: JobHandlerCatalogService,
) {

    private val logger = LoggerFactory.getLogger(javaClass)

    /** 分页查询（q/filter/sort/page/size 五参数标准；filter 白名单见 JobDefinitionRsqlFilterAdapter） */
    @GetMapping
    @Operation(summary = "分页查询任务定义", description = "五参数标准：q（display_name/handler_name/description 关键词）" +
        "/ filter（RSQL：domain_tag/kind/enabled/handler_name/trigger_policy/log_policy/created_by 等）" +
        "/ sort / page / size；响应含 next_fire_at、handler_missing 与最近一次执行摘要投影")
    fun page(
        @Parameter(description = "关键词") @RequestParam(required = false) q: String?,
        @Parameter(description = "RSQL 过滤（AND 子集）") @RequestParam(required = false) filter: String?,
        @Parameter(description = "排序，如 handler_name,-created_at") @RequestParam(required = false) sort: String?,
        @Parameter(description = "页码（1-based）") @RequestParam(required = false) page: Long?,
        @Parameter(description = "每页大小（默认 20，上限 100）") @RequestParam(required = false) size: Long?,
    ): PageResult<JobDefinitionResp> =
        jobAdminService.pageByFilter(filter, q, sort, PageRequests.clampPage(page), PageRequests.clampSize(size))

    @GetMapping("/{uuid}")
    @Operation(summary = "任务定义详情")
    fun get(@Parameter(description = "定义 UUID") @PathVariable uuid: String): JobDefinitionResp =
        jobAdminService.get(uuid)

    /** 执行器目录（本进程 getBeansOfType(JobHandler)，新建/触发下拉数据源；对象内嵌列表） */
    @GetMapping("/handlers")
    @Operation(summary = "执行器目录", description = "本进程可用的 JobHandler bean 清单")
    fun handlers(): JobHandlerCatalogResp =
        JobHandlerCatalogResp(
            jobHandlerCatalogService.list().map {
                JobHandlerCatalogItemResp(beanName = it.beanName, simpleClassName = it.simpleClassName, displayName = it.displayName)
            }
        )

    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    @RequiresPermission(value = ["system:job:create"])
    @Operation(summary = "创建任务定义", description = "kind↔cron/interval 恒等校验 + cron 归一粗检；创建即 enabled=true")
    fun create(@Valid @RequestBody req: JobDefinitionCreateReq): JobDefinitionResp {
        logger.info("创建任务定义: handler={}", req.handler_name)
        return jobAdminService.create(req, currentOperator())
    }

    @PatchMapping("/{uuid}")
    @RequiresPermission(value = ["system:job:update"])
    @Operation(summary = "更新任务定义", description = "PATCH 语义（null=不改）；handler_name/kind/trigger_policy 身份字段不可改；" +
        "cron/参数/启停变更由 reconciler 秒级收敛进 Quartz")
    fun update(
        @Parameter(description = "定义 UUID") @PathVariable uuid: String,
        @Valid @RequestBody req: JobDefinitionUpdateReq,
    ): JobDefinitionResp {
        logger.info("更新任务定义: uuid={}", uuid)
        return jobAdminService.update(uuid, req, currentOperator())
    }

    /** 手动触发：202 + request_uuid 回执，console 按 request_uuid 轮询执行记录（D6 同源同表） */
    @PostMapping("/{uuid}/trigger")
    @ResponseStatus(HttpStatus.ACCEPTED)
    @RequiresPermission(value = ["system:job:trigger"])
    @Operation(summary = "手动触发任务", description = "异步受理（202 + request_uuid 回执）；执行记录经 request_uuid 回链，" +
        "trigger_source=manual 与定时触发同源同表；停用定义 → 409")
    fun trigger(
        @Parameter(description = "定义 UUID") @PathVariable uuid: String,
        @RequestBody(required = false) req: JobTriggerReq?,
    ): JobTriggerResp {
        val operator = currentOperator()
        logger.info("手动触发任务: uuid={} operator={}", uuid, operator)
        return jobTriggerService.submit(uuid, req, operator)
    }

    private fun currentOperator(): String =
        SecurityUtils.getCurrentUsername()
            ?: throwError(ErrorCodeEnum.AUTHENTICATION_FAILED, "缺少会话，无法识别操作人")
}
