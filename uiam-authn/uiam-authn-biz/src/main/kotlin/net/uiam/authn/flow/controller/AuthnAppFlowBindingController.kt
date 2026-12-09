package net.uiam.authn.flow.controller

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import jakarta.validation.Valid
import org.springframework.web.bind.annotation.DeleteMapping
import org.springframework.web.bind.annotation.PutMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController
import net.uiam.audit.annotation.Audited
import net.uiam.audit.domain.enums.AuditActionEnum
import net.uiam.authn.flow.domain.req.BindAppFlowReq
import net.uiam.authn.flow.domain.resp.FlowResp
import net.uiam.authn.flow.service.IFlowAdminService
import net.uiam.authz.annotation.RequiresPermission

/**
 * 管理面 - 应用↔flow 绑定 Controller（修复轮 SPEC-GAP，spec §五 解析链第 2 步）
 *
 * 路径前缀：/admv1/authn-app-flow-bindings
 *
 * `authn_app_flow_bindings` 的唯一写入路径：PUT 为 upsert（同
 * application_id + designation 覆盖），DELETE 物理解绑。flow_slug 可达性
 * 校验（应用所属租户 + 系统内置回退）在 [IFlowAdminService.bindAppFlow]。
 * 本资源无独立 Resp 契约：绑定结果以生效的目标流程（FlowResp）回显。
 *
 * @author UIAM Team
 * @since 2026-09-19
 */
@Tag(name = "🔐 认证流程", description = "应用↔认证流程绑定（应用维度的流程指向）")
@RestController("authnAppFlowBindingController")
@RequestMapping("/admv1/authn-app-flow-bindings")
open class AuthnAppFlowBindingController(
    private val flowAdminService: IFlowAdminService,
) {

    @Operation(summary = "绑定应用目标流程（upsert：同应用+用途覆盖）")
    @PutMapping
    @Audited(module = "认证流程", action = AuditActionEnum.UPDATE)
    @RequiresPermission(value = ["authn-flow:manage"])
    fun bind(@Valid @RequestBody req: BindAppFlowReq): FlowResp = flowAdminService.bindAppFlow(req)

    @Operation(summary = "解绑应用目标流程（物理删除）")
    @DeleteMapping
    @Audited(module = "认证流程", action = AuditActionEnum.DELETE)
    @RequiresPermission(value = ["authn-flow:manage"])
    fun unbind(
        @RequestParam(name = "app_uuid") appUuid: String,
        @RequestParam(name = "designation", defaultValue = "AUTHENTICATION") designation: String,
    ) = flowAdminService.unbindAppFlow(appUuid, designation)
}
