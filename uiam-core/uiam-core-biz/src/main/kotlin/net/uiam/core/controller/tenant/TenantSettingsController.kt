package net.uiam.core.controller.tenant

import net.uiam.core.controller.BaseController
import net.uiam.core.domain.req.TenantSettingsUpdateReq
import net.uiam.core.domain.resp.TenantSettingsResp
import net.uiam.core.service.tenant.ITenantSettingsService
import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.web.bind.annotation.*
import jakarta.validation.Valid
import net.uiam.audit.annotation.Audited
import net.uiam.audit.domain.enums.AuditActionEnum
import net.uiam.audit.domain.enums.AuditTypeEnum
import net.uiam.audit.domain.enums.RiskLevelEnum
import net.uiam.authz.annotation.RequiresPermission

/**
 * 租户设置 Controller
 *
 * 提供租户管理员管理本租户设置的API
 *
 * 路径前缀：/admv1/tenant/settings
 *
 * @author UIAM Team
 * @since 2026-03-08
 */
@Tag(name = "⚙️ 租户设置", description = "租户管理员管理租户配置")
@RestController
@RequestMapping("/admv1/tenant/settings")
class TenantSettingsController(
    private val tenantSettingsService: ITenantSettingsService
) : BaseController() {

    /**
     * 获取当前租户设置
     *
     * GET /admv1/tenant/settings
     */
    @GetMapping
    @Operation(
        summary = "获取租户设置",
        description = "获取当前租户的配置信息，包括基本信息、配额、安全策略、通知设置"
    )
    fun getTenantSettings(): TenantSettingsResp {
        return tenantSettingsService.getCurrentTenantSettings()
    }

    /**
     * 更新当前租户设置
     *
     * PUT /admv1/tenant/settings
     */
    @PutMapping
    @Audited(
        type = AuditTypeEnum.DATA,
        action = AuditActionEnum.UPDATE,
        module = "租户设置",
        description = "更新租户配置",
        targetType = "TenantSettings",
        riskLevel = RiskLevelEnum.MEDIUM,
        recordBody = true
    )
    @RequiresPermission(value = ["tenant:settings:update"])
    @Operation(
        summary = "更新租户设置",
        description = "更新当前租户的配置信息，包括基本信息、配额、安全策略、通知设置"
    )
    fun updateTenantSettings(
        @Valid @RequestBody request: TenantSettingsUpdateReq
    ): TenantSettingsResp {
        return tenantSettingsService.updateCurrentTenantSettings(request)
    }
}
