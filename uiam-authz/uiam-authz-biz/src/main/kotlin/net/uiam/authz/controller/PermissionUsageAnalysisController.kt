package net.uiam.authz.controller

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController
import net.uiam.authz.domain.resp.PermissionUsageAnalysisResp
import net.uiam.authz.domain.resp.PermissionUsageSummaryResp
import net.uiam.authz.service.impl.PermissionUsageAnalysisService
import net.uiam.core.context.RequestContext
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.jooq.extension.PageRequests

/**
 * 权限使用分析（permission-usage-analysis S5）。
 *
 * S2 使用事实 × S4 端点绑定的读时 join 视图：僵尸权限（从未使用）、休眠权限、
 * 未归因端点。只读，当前租户。
 *
 * @author UIAM Team
 * @since 2026-09-13
 */
@Tag(name = "🔑 权限使用分析", description = "权限端点使用画像与僵尸权限识别（使用采样 × 端点绑定的读侧视图）")
@RestController
@RequestMapping("/admv1/permission-usage")
class PermissionUsageAnalysisController(
    private val analysisService: PermissionUsageAnalysisService
) {

    @Operation(
        summary = "分页查询权限使用分析",
        description = "当前租户的绑定权限 × 端点 × 聚合使用事实；status 筛选 ACTIVE/DORMANT/NEVER_USED，" +
            "days 为观察窗口（默认 30，钳 1..365）；排序固定僵尸优先（last_used_at 空在前）"
    )
    @GetMapping("/analysis")
    fun analysis(
        @RequestParam(required = false) days: Int?,
        @RequestParam(required = false) status: String?,
        @RequestParam(required = false) page: Long?,
        @RequestParam(defaultValue = "20") size: Long,
    ): PageResult<PermissionUsageAnalysisResp> {
        val tenantId = RequestContext.requireTenantId()
        return analysisService.pageAnalysis(
            tenantId = tenantId,
            days = days,
            status = status,
            pageNum = PageRequests.clampPage(page),
            pageSize = PageRequests.clampSize(size),
        )
    }

    @Operation(
        summary = "权限使用汇总",
        description = "绑定权限数与 ACTIVE/DORMANT/NEVER_USED 计数，及未归因端点数（绑定覆盖缺口信号）"
    )
    @GetMapping("/summary")
    fun summary(
        @RequestParam(required = false) days: Int?,
    ): PermissionUsageSummaryResp {
        val tenantId = RequestContext.requireTenantId()
        return analysisService.summary(tenantId, days)
    }
}
