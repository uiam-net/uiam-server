package net.uiam.authn.flow.controller

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import jakarta.validation.Valid
import org.springframework.web.bind.annotation.DeleteMapping
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.PutMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController
import net.uiam.audit.annotation.Audited
import net.uiam.audit.domain.enums.AuditActionEnum
import net.uiam.authn.flow.domain.req.BindPolicyReq
import net.uiam.authn.flow.domain.req.BindStageReq
import net.uiam.authn.flow.domain.req.CreateFlowReq
import net.uiam.authn.flow.domain.resp.FlowResp
import net.uiam.authn.flow.domain.resp.PolicyResp
import net.uiam.authn.flow.service.IFlowAdminService
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import tech.zhenbei.unilibs.rest.pagination.PageResult

/**
 * 管理面 - 认证流程 Controller（task-12，spec §6.2 管理面 CRUD）
 *
 * 路径前缀：/admv1/authn-flows
 *
 * 与执行面（/v1/authn/flow-instances，匿名可达）相反，本控制器写端点带
 * `@RequiresPermission("authn-flow:manage")`、全端点 `@Audited`；控制器零业务、
 * 纯委托（slug 唯一预检/系统行守卫/绑定校验均在 [IFlowAdminService]）。
 *
 * @author UIAM Team
 * @since 2026-09-19
 */
@Tag(name = "🔐 认证流程", description = "认证流程（flow）定义管理与 stage/policy 绑定")
@RestController("authnFlowAdminController")
@RequestMapping("/admv1/authn-flows")
open class AuthnFlowAdminController(
    private val flowAdminService: IFlowAdminService,
) {

    @Operation(summary = "创建流程（slug 租户内唯一，含软删历史占用预检）")
    @PostMapping
    @Audited(module = "认证流程", action = AuditActionEnum.CREATE)
    @RequiresPermission(value = ["authn-flow:manage"])
    fun create(@Valid @RequestBody req: CreateFlowReq): FlowResp = flowAdminService.createFlow(req)

    @Operation(
        summary = "流程分页",
        description = "标准参数：q(关键词，命中 slug/name)/page/size；filter/sort 本期未接",
    )
    @GetMapping
    @Audited(module = "认证流程", action = AuditActionEnum.READ)
    fun list(
        @RequestParam(required = false) q: String?,
        @RequestParam(defaultValue = "1") page: Long,
        @RequestParam(defaultValue = "20") size: Long,
    ): PageResult<FlowResp> = flowAdminService.listFlows(q, page, size)

    @Operation(summary = "按 uuid 查流程")
    @GetMapping("/{uuid}")
    @Audited(module = "认证流程", action = AuditActionEnum.READ)
    fun get(@PathVariable uuid: String): FlowResp =
        flowAdminService.getFlow(uuid)
            ?: throwError(ErrorCodeEnum.FLOW_NOT_FOUND, "认证流程不存在: $uuid")

    @Operation(summary = "全量更新流程（系统内置流程不可修改）")
    @PutMapping("/{uuid}")
    @Audited(module = "认证流程", action = AuditActionEnum.UPDATE)
    @RequiresPermission(value = ["authn-flow:manage"])
    fun update(@PathVariable uuid: String, @Valid @RequestBody req: CreateFlowReq): FlowResp =
        flowAdminService.updateFlow(uuid, req)

    @Operation(summary = "删除流程（软删；系统内置不可删；挂载点级联清理）")
    @DeleteMapping("/{uuid}")
    @Audited(module = "认证流程", action = AuditActionEnum.DELETE)
    @RequiresPermission(value = ["authn-flow:manage"])
    fun delete(@PathVariable uuid: String): FlowResp = flowAdminService.deleteFlow(uuid)

    @Operation(summary = "绑定 stage 到流程（order_num 流程内空闲）")
    @PostMapping("/{uuid}/stages")
    @Audited(module = "认证流程", action = AuditActionEnum.CREATE)
    @RequiresPermission(value = ["authn-flow:manage"])
    fun bindStage(@PathVariable uuid: String, @Valid @RequestBody req: BindStageReq): FlowResp =
        flowAdminService.bindStage(uuid, req)

    @Operation(
        summary = "挂载 policy（flow 级或 binding 级二选一）",
        description = "body 不带 stage_binding_uuid → flow 级挂载；带 → 挂到指定流程-阶段绑定",
    )
    @PostMapping("/{uuid}/policies")
    @Audited(module = "认证流程", action = AuditActionEnum.CREATE)
    @RequiresPermission(value = ["authn-flow:manage"])
    fun bindPolicy(@PathVariable uuid: String, @Valid @RequestBody req: BindPolicyReq): PolicyResp =
        flowAdminService.bindPolicy(flowUuid = uuid, stageBindingUuid = req.stageBindingUuid, req = req)

    @Operation(
        summary = "解绑 policy",
        description = "query 不带 stage_binding_uuid → 解 flow 级挂载；带 → 解指定流程-阶段绑定上的挂载",
    )
    @DeleteMapping("/{uuid}/policies/{policyUuid}")
    @Audited(module = "认证流程", action = AuditActionEnum.DELETE)
    @RequiresPermission(value = ["authn-flow:manage"])
    fun unbindPolicy(
        @PathVariable uuid: String,
        @PathVariable policyUuid: String,
        @RequestParam(name = "stage_binding_uuid", required = false) stageBindingUuid: String?,
    ) = flowAdminService.unbindPolicy(uuid, policyUuid, stageBindingUuid)
}
