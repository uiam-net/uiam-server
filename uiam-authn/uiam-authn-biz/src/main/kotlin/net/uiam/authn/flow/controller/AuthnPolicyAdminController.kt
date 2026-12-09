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
import net.uiam.authn.flow.domain.req.CreatePolicyReq
import net.uiam.authn.flow.domain.resp.PolicyResp
import net.uiam.authn.flow.service.IFlowAdminService
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import tech.zhenbei.unilibs.rest.pagination.PageResult

/**
 * 管理面 - 认证策略 Controller（task-12，spec §六/§七）
 *
 * 路径前缀：/admv1/authn-policies
 *
 * 与 ABAC 策略（/admv1/abac-policies）同构但**不共用表**（spec §七：生命周期
 * 与作用域语义不同）；条件表达式为 SpEL，落库前随 create/update dry-run 校验，
 * 亦提供独立校验端点（同 ABAC 风格：解析 dry-run，返回错误列表）。
 *
 * @author UIAM Team
 * @since 2026-09-19
 */
@Tag(name = "🔐 认证流程", description = "认证策略（policy）管理与条件表达式校验")
@RestController("authnPolicyAdminController")
@RequestMapping("/admv1/authn-policies")
open class AuthnPolicyAdminController(
    private val flowAdminService: IFlowAdminService,
) {

    @Operation(summary = "创建策略（有 space_uuid 为空间策略，否则租户全局）")
    @PostMapping
    @Audited(module = "认证流程", action = AuditActionEnum.CREATE)
    @RequiresPermission(value = ["authn-flow:manage"])
    fun create(@Valid @RequestBody req: CreatePolicyReq): PolicyResp = flowAdminService.createPolicy(req)

    @Operation(summary = "策略分页", description = "标准参数：q(关键词，命中 name)/page/size；filter/sort 本期未接")
    @GetMapping
    @Audited(module = "认证流程", action = AuditActionEnum.READ)
    fun list(
        @RequestParam(required = false) q: String?,
        @RequestParam(defaultValue = "1") page: Long,
        @RequestParam(defaultValue = "20") size: Long,
    ): PageResult<PolicyResp> = flowAdminService.listPolicies(q, page, size)

    @Operation(summary = "按 uuid 查策略")
    @GetMapping("/{uuid}")
    @Audited(module = "认证流程", action = AuditActionEnum.READ)
    fun get(@PathVariable uuid: String): PolicyResp =
        flowAdminService.getPolicy(uuid)
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "认证策略不存在: $uuid")

    @Operation(summary = "全量更新策略")
    @PutMapping("/{uuid}")
    @Audited(module = "认证流程", action = AuditActionEnum.UPDATE)
    @RequiresPermission(value = ["authn-flow:manage"])
    fun update(@PathVariable uuid: String, @Valid @RequestBody req: CreatePolicyReq): PolicyResp =
        flowAdminService.updatePolicy(uuid, req)

    @Operation(summary = "删除策略（软删；挂载点残留引用由引擎装配时静默丢弃）")
    @DeleteMapping("/{uuid}")
    @Audited(module = "认证流程", action = AuditActionEnum.DELETE)
    @RequiresPermission(value = ["authn-flow:manage"])
    fun delete(@PathVariable uuid: String): PolicyResp = flowAdminService.deletePolicy(uuid)

    @Operation(summary = "条件表达式校验（不落库）")
    @PostMapping("/validation")
    @RequiresPermission(value = ["authn-flow:manage"])
    @Audited(module = "认证流程", action = AuditActionEnum.READ)
    fun validate(@RequestBody condition: Map<String, String>): Map<String, Any> {
        val errors = flowAdminService.validateCondition(condition["condition"] ?: "")
        return mapOf(
            "valid" to errors.isEmpty(),
            "errors" to errors,
        )
    }
}
