package net.uiam.authz.controller

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.authz.domain.req.RoleSlimmingAnalysisReq
import net.uiam.authz.domain.resp.RolePermissionUsageRowResp
import net.uiam.authz.domain.resp.RoleSlimmingAnalysisResp
import net.uiam.authz.service.impl.RoleMiningService
import net.uiam.core.context.RequestContext
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.jooq.extension.PageRequests

/**
 * 角色挖掘（role-mining S6）。
 *
 * 角色 × 绑定权限 × 持有者使用的确定性矩阵 + LLM 瘦身顾问（只解释建议，零写入）。
 *
 * @author UIAM Team
 * @since 2026-09-13
 */
@Tag(name = "🔑 角色挖掘", description = "角色权限使用矩阵与 AI 瘦身建议（使用采样 × 端点绑定 × 角色持有关系）")
@RestController
@RequestMapping("/admv1/role-mining")
class RoleMiningController(
    private val roleMiningService: RoleMiningService
) {

    @Operation(
        summary = "分页查询角色权限使用矩阵",
        description = "当前租户的启用角色 × 绑定权限 × 持有者使用聚合；usage_status 口径同权限使用分析" +
            "（NEVER_USED/DORMANT/ACTIVE，days 默认 30、钳 1..365）；排序：角色分组 + 角色内僵尸优先"
    )
    @GetMapping("/usage")
    fun usageMatrix(
        @RequestParam(required = false) days: Int?,
        @RequestParam(required = false) status: String?,
        @RequestParam(required = false) page: Long?,
        @RequestParam(defaultValue = "20") size: Long,
    ): PageResult<RolePermissionUsageRowResp> {
        val tenantId = RequestContext.requireTenantId()
        return roleMiningService.pageMatrix(
            tenantId = tenantId,
            days = days,
            status = status,
            pageNum = PageRequests.clampPage(page),
            pageSize = PageRequests.clampSize(size),
        )
    }

    @Operation(
        summary = "AI 角色瘦身分析",
        description = "把确定性使用矩阵喂给 LLM，产出按角色的 KEEP/TRIM 建议与未使用/边界权限清单；" +
            "白名单钳制（引用必须来自矩阵），零写入，仅供人工确认。未配置 uiam.ai.llm 时报 AI_NOT_CONFIGURED"
    )
    @PostMapping("/slimming-analysis")
    @RequiresPermission(value = ["tenant:role:view"])
    fun slimmingAnalysis(
        @RequestBody(required = false) request: RoleSlimmingAnalysisReq?,
    ): RoleSlimmingAnalysisResp {
        val tenantId = RequestContext.requireTenantId()
        return roleMiningService.slimmingAnalysis(tenantId, request?.days)
    }
}
