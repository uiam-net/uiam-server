package net.uiam.core.controller.system

import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.req.UpdateTenantQuotaReq
import net.uiam.core.domain.resp.TenantQuotaUsageResp
import net.uiam.core.exception.throwError
import net.uiam.core.service.system.ITenantQuotaService
import net.uiam.core.service.authz.IRoleCheckService
import net.uiam.core.util.SecurityUtils
import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.Parameter
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.web.bind.annotation.*
import jakarta.validation.Valid
import net.uiam.authz.annotation.RequiresPermission

/**
 * 租户配额管理 Controller
 *
 * 提供租户配额查询和管理的 API
 *
 * 路径前缀：/sysv1/tenants/{tenantId}/quota
 *
 * @author UIAM Team
 */
@Tag(name = "📊 租户配额管理", description = "租户配额查询与管理")
@RestController
@RequestMapping("/sysv1/tenants/{tenantId}/quota")
class TenantQuotaController(
    private val tenantQuotaService: ITenantQuotaService,
    private val roleCheckService: IRoleCheckService
) {

    private fun requireSystemAdmin() {
        if (!roleCheckService.isSystemAdmin()) {
            throw org.springframework.security.access.AccessDeniedException("仅系统管理员可执行此操作")
        }
    }

    /**
     * 获取租户配额使用情况
     *
     * @param tenantId 租户ID
     * @return 配额使用情况
     */
    @GetMapping
    @Operation(summary = "获取配额使用情况", description = "获取指定租户的配额使用情况")
    fun getQuotaUsage(
        @Parameter(description = "租户ID") @PathVariable("tenantId") tenantId: String
    ): TenantQuotaUsageResp {
        requireSystemAdmin()
        return tenantQuotaService.getQuotaUsage(tenantId.toLongOrNull() ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的租户ID"))
    }

    /**
     * 更新租户配额
     *
     * @param tenantId 租户ID
     * @param request 配额更新请求
     */
    @PutMapping
    @RequiresPermission(value = ["system:tenant:update"])
    @Operation(summary = "更新租户配额", description = "更新指定租户的用户配额和空间配额")
    fun updateQuota(
        @Parameter(description = "租户ID") @PathVariable("tenantId") tenantId: String,
        @Valid @RequestBody request: UpdateTenantQuotaReq
    ) {
        requireSystemAdmin()
        tenantQuotaService.updateQuota(tenantId.toLongOrNull() ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的租户ID"), request.userQuota, request.spaceQuota)
    }

    /**
     * 检查用户配额是否已满
     *
     * @param tenantId 租户ID
     * @return true-可以创建，false-配额已满
     */
    @GetMapping("/check-user")
    @Operation(summary = "检查用户配额", description = "检查租户的用户配额是否已满")
    fun canCreateUser(
        @Parameter(description = "租户ID") @PathVariable("tenantId") tenantId: String
    ): Map<String, Boolean> {
        requireSystemAdmin()
        val canCreate = tenantQuotaService.canCreateUser(tenantId.toLongOrNull() ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的租户ID"))
        return mapOf("canCreate" to canCreate)
    }

    /**
     * 检查空间配额是否已满
     *
     * @param tenantId 租户ID
     * @return true-可以创建，false-配额已满
     */
    @GetMapping("/check-space")
    @Operation(summary = "检查空间配额", description = "检查租户的空间配额是否已满")
    fun canCreateSpace(
        @Parameter(description = "租户ID") @PathVariable("tenantId") tenantId: String
    ): Map<String, Boolean> {
        requireSystemAdmin()
        val canCreate = tenantQuotaService.canCreateSpace(tenantId.toLongOrNull() ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的租户ID"))
        return mapOf("canCreate" to canCreate)
    }
}
