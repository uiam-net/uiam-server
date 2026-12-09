package net.uiam.agent.outbound.controller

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
import net.uiam.agent.outbound.domain.req.OutboundProviderCreateReq
import net.uiam.agent.outbound.domain.req.OutboundProviderUpdateReq
import net.uiam.agent.outbound.domain.req.OutboundToolAuthzCreateReq
import net.uiam.agent.outbound.domain.resp.OutboundGrantResp
import net.uiam.agent.outbound.domain.resp.OutboundProviderResp
import net.uiam.agent.outbound.domain.resp.OutboundToolAuthzResp
import net.uiam.agent.outbound.service.OutboundProviderAdminService
import net.uiam.authz.annotation.RequiresPermission
import tech.zhenbei.unilibs.rest.pagination.PageResult

@RestController
@RequestMapping("/admv1/agent-outbound")
@Tag(name = "Agent Outbound Governance", description = "出站第三方 OAuth Provider、工具授权规则与 Grant 治理")
class OutboundAdminController(
    private val adminService: OutboundProviderAdminService
) {
    @GetMapping("/providers")
    @RequiresPermission(value = ["tenant:agent:view"])
    @Operation(summary = "分页查询出站 OAuth Provider")
    fun pageProviders(
        @RequestParam(defaultValue = "1") page: Long,
        @RequestParam(defaultValue = "20") size: Long
    ): PageResult<OutboundProviderResp> = adminService.pageProviders(page, size)

    @PostMapping("/providers")
    @RequiresPermission(value = ["tenant:agent:update"])
    @Operation(summary = "创建出站 OAuth Provider")
    fun createProvider(@Valid @RequestBody req: OutboundProviderCreateReq): OutboundProviderResp =
        adminService.createProvider(req)

    @GetMapping("/providers/{id}")
    @RequiresPermission(value = ["tenant:agent:view"])
    @Operation(summary = "查询出站 OAuth Provider 详情")
    fun getProvider(@PathVariable("id") id: String): OutboundProviderResp =
        adminService.getProvider(id)

    @PutMapping("/providers/{id}")
    @RequiresPermission(value = ["tenant:agent:update"])
    @Operation(summary = "更新出站 OAuth Provider")
    fun updateProvider(
        @PathVariable("id") id: String,
        @Valid @RequestBody req: OutboundProviderUpdateReq
    ): OutboundProviderResp = adminService.updateProvider(id, req)

    @DeleteMapping("/providers/{id}")
    @RequiresPermission(value = ["tenant:agent:update"])
    @Operation(summary = "删除出站 OAuth Provider")
    fun deleteProvider(@PathVariable("id") id: String): Map<String, Boolean> =
        mapOf("deleted" to adminService.deleteProvider(id))

    @GetMapping("/tool-authorizations")
    @RequiresPermission(value = ["tenant:agent:view"])
    @Operation(summary = "分页查询工具级显式授权规则")
    fun pageToolAuthz(
        @RequestParam(defaultValue = "1") page: Long,
        @RequestParam(defaultValue = "20") size: Long,
        @RequestParam(required = false, name = "tool_name") toolName: String?,
        @RequestParam(required = false) effect: String?
    ): PageResult<OutboundToolAuthzResp> = adminService.pageToolAuthz(page, size, toolName, effect)

    @PostMapping("/tool-authorizations")
    @RequiresPermission(value = ["tenant:agent:update"])
    @Operation(summary = "创建工具级显式授权规则")
    fun createToolAuthz(@Valid @RequestBody req: OutboundToolAuthzCreateReq): OutboundToolAuthzResp =
        adminService.createToolAuthz(req)

    @DeleteMapping("/tool-authorizations/{id}")
    @RequiresPermission(value = ["tenant:agent:update"])
    @Operation(summary = "删除工具级显式授权规则")
    fun deleteToolAuthz(@PathVariable("id") id: String): Map<String, Boolean> =
        mapOf("deleted" to adminService.deleteToolAuthz(id))

    @GetMapping("/grants")
    @RequiresPermission(value = ["tenant:agent:view"])
    @Operation(summary = "分页查询用户出站 Grant")
    fun pageGrants(
        @RequestParam(defaultValue = "1") page: Long,
        @RequestParam(defaultValue = "20") size: Long
    ): PageResult<OutboundGrantResp> = adminService.pageGrants(page, size)

    @PostMapping("/grants/{id}/revoke")
    @RequiresPermission(value = ["tenant:agent:update"])
    @Operation(summary = "管理员强撤出站 Grant")
    fun revokeGrant(@PathVariable("id") id: String): OutboundGrantResp =
        adminService.revokeGrantAdmin(id)
}
