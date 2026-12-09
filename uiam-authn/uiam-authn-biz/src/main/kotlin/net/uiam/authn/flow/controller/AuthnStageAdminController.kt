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
import net.uiam.authn.flow.domain.req.CreateStageReq
import net.uiam.authn.flow.domain.resp.StageResp
import net.uiam.authn.flow.service.IFlowAdminService
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import tech.zhenbei.unilibs.rest.pagination.PageResult

/**
 * 管理面 - 认证阶段 Controller（task-12，spec §6.2 管理面 CRUD）
 *
 * 路径前缀：/admv1/authn-stages
 *
 * 与 [AuthnFlowAdminController] 同构：写端点 `@RequiresPermission("authn-flow:manage")`、
 * 全端点 `@Audited`、控制器零业务纯委托。
 *
 * @author UIAM Team
 * @since 2026-09-19
 */
@Tag(name = "🔐 认证流程", description = "认证阶段（stage）参数化配置管理")
@RestController("authnStageAdminController")
@RequestMapping("/admv1/authn-stages")
open class AuthnStageAdminController(
    private val flowAdminService: IFlowAdminService,
) {

    @Operation(summary = "创建阶段（stage_type 限 IDENTIFICATION/MFA_VALIDATE/TENANT_SELECTION/METHOD_CHOOSER）")
    @PostMapping
    @Audited(module = "认证流程", action = AuditActionEnum.CREATE)
    @RequiresPermission(value = ["authn-flow:manage"])
    fun create(@Valid @RequestBody req: CreateStageReq): StageResp = flowAdminService.createStage(req)

    @Operation(summary = "阶段分页", description = "标准参数：q(关键词，命中 name)/page/size；filter/sort 本期未接")
    @GetMapping
    @Audited(module = "认证流程", action = AuditActionEnum.READ)
    fun list(
        @RequestParam(required = false) q: String?,
        @RequestParam(defaultValue = "1") page: Long,
        @RequestParam(defaultValue = "20") size: Long,
    ): PageResult<StageResp> = flowAdminService.listStages(q, page, size)

    @Operation(summary = "按 uuid 查阶段")
    @GetMapping("/{uuid}")
    @Audited(module = "认证流程", action = AuditActionEnum.READ)
    fun get(@PathVariable uuid: String): StageResp =
        flowAdminService.getStage(uuid)
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "认证阶段不存在: $uuid")

    @Operation(summary = "全量更新阶段")
    @PutMapping("/{uuid}")
    @Audited(module = "认证流程", action = AuditActionEnum.UPDATE)
    @RequiresPermission(value = ["authn-flow:manage"])
    fun update(@PathVariable uuid: String, @Valid @RequestBody req: CreateStageReq): StageResp =
        flowAdminService.updateStage(uuid, req)

    @Operation(summary = "删除阶段（软删；已挂载的阶段由引擎装配时静默跳过）")
    @DeleteMapping("/{uuid}")
    @Audited(module = "认证流程", action = AuditActionEnum.DELETE)
    @RequiresPermission(value = ["authn-flow:manage"])
    fun delete(@PathVariable uuid: String): StageResp = flowAdminService.deleteStage(uuid)
}
