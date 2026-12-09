package net.uiam.server.controller

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import jakarta.validation.Valid
import org.springframework.security.access.prepost.PreAuthorize
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RestController
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.server.domain.req.TenantProvisionReq
import net.uiam.server.domain.resp.AdminSection
import net.uiam.server.domain.resp.TenantProvisionResp
import net.uiam.server.service.TenantProvisioningService

/**
 * 企业开通编排控制器（spec 2026-09-07 Part A）。
 *
 * 外部平台开通企业专用端点；SecurityConfig HTTP 层 matcher 为第一层守卫，
 * 此处方法级 @PreAuthorize 为纵深防御第二层（system_admin 或 tenant_provisioner）。
 */
@Tag(
    name = "企业开通编排",
    description = "外部平台开企业专用；tenant_provisioner 角色或 system_admin 可调用"
)
@RestController
@RequestMapping("/sysv1/tenants")
class TenantProvisioningController(
    private val provisioningService: TenantProvisioningService
) {

    @PostMapping("/provision")
    @RequiresPermission(value = ["system:tenant:provision"])
    @PreAuthorize("hasAnyAuthority('ROLE_system_admin', 'ROLE_tenant_provisioner')")
    @Operation(
        summary = "企业开通编排",
        description = "一次调用建齐 租户/空间/管理员/角色/应用/连接器/权限码；幂等键=code"
    )
    fun provision(@Valid @RequestBody request: TenantProvisionReq): TenantProvisionResp =
        provisioningService.provision(request)

    @PostMapping("/{tenantUuid}/admin")
    @RequiresPermission(value = ["system:tenant:provision"])
    @PreAuthorize("hasAnyAuthority('ROLE_system_admin', 'ROLE_tenant_provisioner')")
    @Operation(
        summary = "补绑企业管理员",
        description = "admin 节 LATER 模式的后续补绑通道"
    )
    fun bindAdmin(
        @PathVariable tenantUuid: String,
        @Valid @RequestBody admin: TenantProvisionReq.AdminSpec
    ): AdminSection = provisioningService.bindAdmin(tenantUuid, admin)
}
