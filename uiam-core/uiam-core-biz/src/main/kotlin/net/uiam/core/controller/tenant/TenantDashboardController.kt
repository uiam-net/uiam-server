package net.uiam.core.controller.tenant

import net.uiam.core.context.RequestContext
import net.uiam.core.service.tenant.ITenantSettingsService
import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RestController
import net.uiam.core.exception.throwError
import net.uiam.core.domain.enums.ErrorCodeEnum

/**
 * 租户管理员 - 租户管理 Controller
 *
 * V2.0 更新：使用新的 Membership 模型进行统计
 *
 * 提供租户管理员管理本租户的 API：
 * - 租户统计数据
 * - 租户概览信息
 *
 * 路径前缀：/admv1/tenant
 *
 * @author UIAM Team
 * @since 2026-02-27
 */
@Tag(name = "📊 租户管理", description = "租户管理员查看租户统计和概览信息")
@RestController
@RequestMapping("/admv1/tenant")
class TenantDashboardController(
    private val tenantSettingsService: ITenantSettingsService
) {

    private val logger = org.slf4j.LoggerFactory.getLogger(TenantDashboardController::class.java)

    /**
     * 获取租户统计数据
     *
     * GET /admv1/tenant/stats
     */
    @GetMapping("/stats")
    @Operation(summary = "获取租户统计数据", description = "获取当前租户和空间的统计信息")
    fun getTenantStats(): Map<String, Any?> {
        // 验证空间上下文
        if (!RequestContext.hasSpace()) {
            throwError(ErrorCodeEnum.INVALID_PARAMETER, "空间上下文未设置，请提供 X-Space-Id Header")
        }

        logger.debug("获取租户统计数据，空间ID: {}", RequestContext.getSpaceId())

        // 从上下文获取租户 ID 和空间 ID
        val tenantId = RequestContext.requireTenantId()
        val spaceId = RequestContext.requireSpaceId()

        // V2.0：使用 TenantSettingsService 获取统计信息（已使用 Membership 模型）
        // 设置缺失是业务失败（404 tenant_not_found），不得以 200 + success=false 假成功——
        // 管理台按 data 解析会直接 NPE
        val settings = tenantSettingsService.getTenantSettings(tenantId)
            ?: throwError(ErrorCodeEnum.TENANT_NOT_FOUND, "租户设置不存在")

        return mapOf(
            "success" to true,
            "data" to mapOf(
                "tenantId" to settings.tenantId,
                "tenantName" to settings.tenantName,
                "totalUsers" to settings.usedUsers,
                "totalSpaces" to settings.usedSpaces,
                "maxUsers" to settings.maxUsers,
                "maxSpaces" to settings.maxSpaces,
                "mfaEnabled" to settings.mfaPolicy.enabled,
                "notificationEnabled" to settings.notificationPolicy.enabled
            )
        )
    }
}
