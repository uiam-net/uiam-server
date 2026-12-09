package net.uiam.authz.controller

import net.uiam.authz.domain.req.PermissionCreateReq
import net.uiam.authz.domain.req.PermissionDescriptionApplyReq
import net.uiam.authz.domain.req.PermissionDescriptionGenerateReq
import net.uiam.authz.domain.req.PermissionUpdateReq
import net.uiam.authz.domain.resp.PermissionBatchImportResp
import net.uiam.authz.domain.resp.PermissionDescriptionApplyResp
import net.uiam.authz.domain.resp.PermissionDescriptionSuggestionResp
import net.uiam.authz.domain.resp.PermissionResp
import net.uiam.authz.service.ITenantPermissionService
import net.uiam.authz.service.impl.PermissionDescriptionGenerationService
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.jooq.extension.PageRequests
import tech.zhenbei.unilibs.jooq.rsql.RsqlFilters
import net.uiam.authz.annotation.RequiresPermission
import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import jakarta.validation.Valid
import org.springframework.http.HttpStatus
import org.springframework.web.bind.annotation.*

/**
 * 空间自定义权限管理控制器
 *
 * 提供空间级别的自定义权限 CRUD 管理。
 * 权限数据按空间完全隔离，不同空间的权限互不可见。
 * 租户管理员和空间管理员均可操作（由上层权限校验控制）。
 *
 * 路由设计：/admv1/spaces/permissions
 * - 空间上下文通过 X-Space-Id Header 传入，由 RequestContext 解析
 * - 无需在 URL 中重复 spaceId
 *
 * @author UIAM Team
 * @since 1.0.0
 */
@Tag(name = "🔑 空间权限管理", description = "空间自定义权限的增删改查与启停")
@RestController("authzTenantPermissionController")
@RequestMapping("/admv1/spaces/permissions")
class TenantPermissionController(
    private val tenantPermissionService: ITenantPermissionService,
    private val descriptionGenerationService: PermissionDescriptionGenerationService,
    private val objectMapper: tools.jackson.databind.ObjectMapper
) {

    private val logger = org.slf4j.LoggerFactory.getLogger(TenantPermissionController::class.java)

    // ========== 查询 ==========

    /**
     * 分页查询当前空间的自定义权限列表
     *
     * 标准参数：q(关键词)/filter(RSQL)/sort/page/size；current/size/keyword/type/status
     * 为兼容旧参数，与标准参数合并而非互斥。
     */
    @Operation(
        summary = "查询空间权限列表",
        description = "分页查询当前空间的自定义权限。标准参数：q(关键词)/filter(RSQL)/sort/page/size；" +
            "current/keyword/type/status 为兼容旧参数，与标准参数合并而非互斥"
    )
    @GetMapping
    fun listPermissions(
        @RequestParam(required = false) q: String?,
        @RequestParam(required = false) filter: String?,
        @RequestParam(required = false) sort: String?,
        @RequestParam(required = false) page: Long?,
        @RequestParam(defaultValue = "20") size: Long,
        @RequestParam(required = false) current: Long?,
        @RequestParam(required = false) keyword: String?,
        @RequestParam(required = false) type: String?,
        @RequestParam(required = false) status: Int?
    ): PageResult<PermissionResp> {
        val tenantId = RequestContext.requireTenantId()
        val spaceId = RequestContext.requireSpaceId()
        logger.info("查询空间权限列表: tenantId={}, spaceId={}, page={}, size={}", tenantId, spaceId, page ?: current, size)

        // legacy 单值参数并入标准 filter（合并不拒绝）
        val effectiveFilter = RsqlFilters.merge(
            filter,
            listOf(
                type?.takeIf { it.isNotBlank() }?.let { "type==$it" },
                status?.let { "status==$it" }
            )
        )
        return tenantPermissionService.pageByFilter(
            tenantId = tenantId,
            spaceId = spaceId,
            filter = effectiveFilter,
            q = q ?: keyword,
            sort = sort,
            pageNum = PageRequests.clampPage(page ?: current),
            pageSize = PageRequests.clampSize(size)
        )
    }

    /**
     * 获取权限详情
     */
    @Operation(summary = "获取权限详情", description = "根据 ID 获取当前空间的自定义权限详情")
    @GetMapping("/{permissionId}")
    fun getPermission(@PathVariable permissionId: String): PermissionResp {
        val tenantId = RequestContext.requireTenantId()
        val spaceId = RequestContext.requireSpaceId()
        logger.info("获取权限详情: tenantId={}, spaceId={}, permissionId={}", tenantId, spaceId, permissionId)
        return tenantPermissionService.getTenantPermission(permissionId)
    }

    // ========== 创建 ==========

    /**
     * 创建空间自定义权限
     */
    @Operation(summary = "创建权限", description = "为当前空间创建自定义权限")
    @ResponseStatus(HttpStatus.CREATED)
    @PostMapping
    @RequiresPermission(value = ["tenant:permission:create"])
    fun createPermission(@Valid @RequestBody request: PermissionCreateReq): PermissionResp {
        val tenantId = RequestContext.requireTenantId()
        val spaceId = RequestContext.requireSpaceId()
        logger.info("创建空间权限: tenantId={}, spaceId={}, code={}", tenantId, spaceId, request.code)
        return tenantPermissionService.createTenantPermission(request)
    }

    /**
     * 批量导入权限（迁移期专用）
     */
    @Operation(
        summary = "批量导入权限",
        description = "把外部系统（如业务应用）的权限码批量登记进当前空间。幂等键=code：" +
            "同 code 已存在返回 EXISTED（跳过不报错）；单条失败不影响其余条目，逐条返回结果"
    )
    @PostMapping("/batch")
    @RequiresPermission(value = ["tenant:permission:create"])
    fun batchImportPermissions(@RequestBody body: tools.jackson.databind.JsonNode): PermissionBatchImportResp {
        // R3 §1.1 包键形态 {"items":[...]}；裸数组（旧形态）兼容读取
        val itemsNode = if (body.isArray) body else body.get("items")
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "批量导入请求体须为 {\"items\": [...]} 或裸数组")
        val requests: List<PermissionCreateReq> = objectMapper.convertValue(
            itemsNode,
            objectMapper.typeFactory.constructCollectionType(List::class.java, PermissionCreateReq::class.java)
        )
        val tenantId = RequestContext.requireTenantId()
        val spaceId = RequestContext.requireSpaceId()
        logger.info("批量导入空间权限: tenantId={}, spaceId={}, count={}", tenantId, spaceId, requests.size)
        return tenantPermissionService.batchImportPermissions(requests)
    }

    // ========== 更新 ==========

    /**
     * 更新空间自定义权限
     */
    @Operation(summary = "更新权限", description = "更新当前空间的自定义权限（系统预置权限不可修改）")
    @PutMapping("/{permissionId}")
    @RequiresPermission(value = ["tenant:permission:update"])
    fun updatePermission(
        @PathVariable permissionId: String,
        @Valid @RequestBody request: PermissionUpdateReq
    ): PermissionResp {
        val tenantId = RequestContext.requireTenantId()
        val spaceId = RequestContext.requireSpaceId()
        logger.info("更新空间权限: tenantId={}, spaceId={}, permissionId={}", tenantId, spaceId, permissionId)
        return tenantPermissionService.updateTenantPermission(permissionId, request)
    }

    // ========== 删除 ==========

    /**
     * 删除空间自定义权限
     */
    @Operation(summary = "删除权限", description = "删除当前空间的自定义权限（系统预置权限不可删除）")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @DeleteMapping("/{permissionId}")
    @RequiresPermission(value = ["tenant:permission:delete"])
    fun deletePermission(@PathVariable permissionId: String) {
        val tenantId = RequestContext.requireTenantId()
        val spaceId = RequestContext.requireSpaceId()
        logger.info("删除空间权限: tenantId={}, spaceId={}, permissionId={}", tenantId, spaceId, permissionId)
        tenantPermissionService.deleteTenantPermission(permissionId)
    }

    // ========== 启停 ==========

    /**
     * 启用权限
     */
    @Operation(summary = "启用权限", description = "启用当前空间的自定义权限")
    @PostMapping("/{permissionId}/activate")
    @RequiresPermission(value = ["tenant:permission:update"])
    fun activatePermission(@PathVariable permissionId: String) {
        val tenantId = RequestContext.requireTenantId()
        val spaceId = RequestContext.requireSpaceId()
        logger.info("启用空间权限: tenantId={}, spaceId={}, permissionId={}", tenantId, spaceId, permissionId)
        tenantPermissionService.activateTenantPermission(permissionId)
    }

    /**
     * 禁用权限
     */
    @Operation(summary = "禁用权限", description = "禁用当前空间的自定义权限")
    @PostMapping("/{permissionId}/deactivate")
    @RequiresPermission(value = ["tenant:permission:update"])
    fun deactivatePermission(@PathVariable permissionId: String) {
        val tenantId = RequestContext.requireTenantId()
        val spaceId = RequestContext.requireSpaceId()
        logger.info("禁用空间权限: tenantId={}, spaceId={}, permissionId={}", tenantId, spaceId, permissionId)
        tenantPermissionService.deactivateTenantPermission(permissionId)
    }

    /**
     * 旧形态（弃用窗口）：启用权限（PUT 形态）将在一个发布周期后移除（REST 标准：动作一律 POST）
     */
    @Deprecated("改用 POST /admv1/spaces/permissions/{permissionId}/activate，本路径将在一个发布周期后移除")
    @Operation(summary = "启用权限（旧路径，已弃用）")
    @PutMapping("/{permissionId}/activate")
    @RequiresPermission(value = ["tenant:permission:update"])
    fun activatePermissionLegacy(@PathVariable permissionId: String) {
        activatePermission(permissionId)
    }

    /**
     * 旧形态（弃用窗口）：禁用权限（PUT 形态）将在一个发布周期后移除（REST 标准：动作一律 POST）
     */
    @Deprecated("改用 POST /admv1/spaces/permissions/{permissionId}/deactivate，本路径将在一个发布周期后移除")
    @Operation(summary = "禁用权限（旧路径，已弃用）")
    @PutMapping("/{permissionId}/deactivate")
    @RequiresPermission(value = ["tenant:permission:update"])
    fun deactivatePermissionLegacy(@PathVariable permissionId: String) {
        deactivatePermission(permissionId)
    }

    // ========== AI 描述 ==========

    /**
     * AI 生成缺失权限描述建议（只读，不落库）
     */
    @Operation(
        summary = "AI 生成缺失权限描述",
        description = "为当前空间内描述为空的自建权限批量生成中文描述建议；仅返回建议不落库，" +
            "确认后调用 /descriptions/apply 写回。未配置 uiam.ai.llm 时报 AI_NOT_CONFIGURED"
    )
    @PostMapping("/descriptions/generate")
    @RequiresPermission(value = ["tenant:permission:update"])
    fun generateMissingDescriptions(
        @Valid @RequestBody request: PermissionDescriptionGenerateReq
    ): PermissionDescriptionSuggestionResp {
        val tenantId = RequestContext.requireTenantId()
        val spaceId = RequestContext.requireSpaceId()
        logger.info("AI 生成权限描述: tenantId={}, spaceId={}, maxCount={}", tenantId, spaceId, request.maxCount)
        return descriptionGenerationService.generateMissingDescriptions(request)
    }

    /**
     * 应用描述建议（唯一写库点）
     */
    @Operation(
        summary = "应用权限描述建议",
        description = "把确认过的 AI 描述批量写回权限；逐条 UPDATED/FAILED，系统预置权限会被拒绝"
    )
    @PostMapping("/descriptions/apply")
    @RequiresPermission(value = ["tenant:permission:update"])
    fun applyDescriptionSuggestions(
        @Valid @RequestBody request: PermissionDescriptionApplyReq
    ): PermissionDescriptionApplyResp {
        val tenantId = RequestContext.requireTenantId()
        val spaceId = RequestContext.requireSpaceId()
        logger.info("应用权限描述: tenantId={}, spaceId={}, count={}", tenantId, spaceId, request.items.size)
        return tenantPermissionService.applyDescriptionSuggestions(request)
    }
}
