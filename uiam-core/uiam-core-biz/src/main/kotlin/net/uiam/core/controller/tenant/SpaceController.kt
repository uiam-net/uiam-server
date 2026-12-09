package net.uiam.core.controller.tenant

import tech.zhenbei.unilibs.rest.pagination.toPageAll
import net.uiam.core.controller.BaseController
import tech.zhenbei.unilibs.rest.pagination.PageResult
import net.uiam.core.domain.enums.SpaceStatusEnum
import net.uiam.core.domain.query.ListPageQuery
import net.uiam.core.domain.query.SpaceQuery
import net.uiam.core.domain.req.SpaceBatchCreateReq
import net.uiam.core.domain.req.SpaceBatchDeleteReq
import net.uiam.core.domain.req.SpaceCreateReq
import net.uiam.core.domain.req.SpaceUpdateReq
import net.uiam.core.domain.resp.BatchResultResp
import net.uiam.core.domain.resp.SpaceResp
import net.uiam.core.search.SpaceRsqlFilterAdapter
import net.uiam.core.service.impl.user.SpaceServiceImpl
import tech.zhenbei.unilibs.jooq.extension.PageRequests
import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.web.bind.annotation.*
import jakarta.validation.Valid
import net.uiam.audit.annotation.Audited
import net.uiam.audit.domain.enums.AuditActionEnum
import net.uiam.audit.domain.enums.AuditTypeEnum
import net.uiam.audit.domain.enums.RiskLevelEnum
import net.uiam.authz.annotation.RequiresPermission
import org.slf4j.LoggerFactory
import org.springframework.http.HttpStatus
import net.uiam.core.exception.throwError
import net.uiam.core.domain.enums.ErrorCodeEnum


/**
 * 租户管理员 - 空间管理 Controller
 *
 * 提供租户管理员管理本租户空间的API：
 * - 创建、更新、删除空间
 * - 查询本租户所有空间
 * - 空间状态管理
 * - 批量操作
 *
 * 路径前缀：/tenant/spaces
 *
 * @author UIAM Team
 * @since 2026-02-05
 */
@Tag(name = "🌍 空间管理", description = "租户管理员空间 CRUD、状态管理、批量操作")
@RestController("tenantSpaceController")
@RequestMapping("/admv1/spaces")
class SpaceController(
    // 注入具体实现（同 TenantConfigController 先例）：RSQL 过滤入口 pageListByFilter
    // 携带 jOOQ 类型，不进 uiam-core-api 的 ISpaceService 契约
    private val spaceService: SpaceServiceImpl,
    private val objectMapper: tools.jackson.databind.ObjectMapper
) : BaseController() {
    
    private val logger = LoggerFactory.getLogger(SpaceController::class.java)

    private fun requireSpace(uuid: String): SpaceResp {
        return spaceService.getByUuid(uuid)
            ?: throw NoSuchElementException("空间不存在: $uuid")
    }

    private fun requireSpaceInternalId(uuid: String): Long {
        return requireSpace(uuid).internalId
            ?: throw IllegalStateException("空间内部ID缺失: $uuid")
    }

    /**
     * 创建空间
     *
     * POST /tenant/spaces
     */
    @PostMapping
    @Audited(
        type = AuditTypeEnum.DATA,
        action = AuditActionEnum.CREATE,
        module = "空间管理",
        description = "创建空间",
        targetType = "Space",
        targetId = "#result.id",
        targetName = "#result.name",
        riskLevel = RiskLevelEnum.MEDIUM,
        recordBody = true
    )
    @RequiresPermission(value = ["tenant:space:create"])
    fun createSpace(@Valid @RequestBody request: SpaceCreateReq): SpaceResp {
        return spaceService.createSpace(request)
    }

    /**
     * 更新空间
     *
     * PUT /tenant/spaces/{id}
     */
    @PutMapping("/{id}")
    @Audited(
        type = AuditTypeEnum.DATA,
        action = AuditActionEnum.UPDATE,
        module = "空间管理",
        description = "更新空间",
        targetType = "Space",
        targetId = "#id",
        riskLevel = RiskLevelEnum.LOW,
        recordBody = true
    )
    @RequiresPermission(value = ["tenant:space:update"])
    fun updateSpace(
        @PathVariable("id") id: String,
        @Valid @RequestBody request: SpaceUpdateReq
    ): SpaceResp {
        val internalId = requireSpaceInternalId(id)
        spaceService.validateExists(internalId)
        return spaceService.updateSpace(internalId, request)
    }

    /**
     * 删除空间
     *
     * DELETE /tenant/spaces/{id}
     */
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @DeleteMapping("/{id}")
    @Audited(
        type = AuditTypeEnum.DATA,
        action = AuditActionEnum.DELETE,
        module = "空间管理",
        description = "删除空间",
        targetType = "Space",
        targetId = "#id",
        riskLevel = RiskLevelEnum.HIGH
    )
    @RequiresPermission(value = ["tenant:space:delete"])
    fun deleteSpace(@PathVariable("id") id: String) {
        spaceService.deleteSpace(requireSpaceInternalId(id))
    }

    /**
     * 查询空间详情
     *
     * GET /tenant/spaces/{id}
     */
    @GetMapping("/{id}")
    fun getSpace(@PathVariable("id") id: String): SpaceResp {
        return requireSpace(id)
    }

    /**
     * 查询本租户所有空间（分页，统一查询标准）
     *
     * GET /admv1/spaces?q=xx&filter=type==project&page=1&size=20
     */
    @GetMapping
    @Operation(
        summary = "分页查询空间",
        description = "标准参数：q(关键词)/filter(RSQL)/sort/page/size；" +
            "page_num/page_size（ListPageQuery）为兼容旧参数，与标准参数合并而非互斥"
    )
    fun pageList(
        @RequestParam(required = false) q: String?,
        @RequestParam(required = false) filter: String?,
        @RequestParam(required = false) sort: String?,
        @RequestParam(required = false) page: Long?,
        @RequestParam(required = false) size: Long?,
        query: ListPageQuery
    ): PageResult<SpaceResp> {
        val tenantId = requireCurrentTenantId()
        val extra = listOfNotNull(
            SpaceRsqlFilterAdapter.parse(filter),
            SpaceRsqlFilterAdapter.keyword(q)
        ).reduceOrNull { acc, next -> acc.and(next) }
        logger.info("Controller: tenantId={}, pageNum={}, pageSize={}", tenantId, page ?: query.pageNum, size ?: query.pageSize)
        val result = spaceService.pageListByFilter(
            tenantId = tenantId.toLongOrNull() ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的租户ID"),
            extraCondition = extra,
            orderBy = SpaceRsqlFilterAdapter.sort(sort),
            pageNum = PageRequests.clampPage(page ?: query.pageNum?.toLong()),
            pageSize = PageRequests.clampSize(size ?: query.pageSize?.toLong())
        )
        logger.info("Controller: 返回结果 total={}, data.size={}", result.pagination.total, result.data.size)
        return result
    }

    /**
     * 激活空间
     *
     * POST /tenant/spaces/{id}/activate
     */
    @PostMapping("/{id}/activate")
    @RequiresPermission(value = ["tenant:space:update"])
    fun activateSpace(@PathVariable("id") id: String) {
        spaceService.updateStatus(requireSpaceInternalId(id), false)
    }

    /**
     * 暂停空间
     *
     * POST /tenant/spaces/{id}/suspend
     */
    @PostMapping("/{id}/suspend")
    @RequiresPermission(value = ["tenant:space:update"])
    fun suspendSpace(@PathVariable("id") id: String) {
        spaceService.updateStatus(requireSpaceInternalId(id), true)
    }

    /**
     * 验证空间存在
     *
     * POST /tenant/spaces/{id}/validate
     */
    @PostMapping("/{id}/validate")
    @RequiresPermission(value = ["tenant:space:view"])
    fun validateSpace(@PathVariable("id") id: String) {
        spaceService.validateExists(requireSpaceInternalId(id))
    }

    // ========== 批量操作 ==========

    @PostMapping("/batch")
    @Audited(
        type = AuditTypeEnum.DATA,
        action = AuditActionEnum.CREATE,
        module = "空间管理",
        description = "批量创建空间",
        targetType = "Space",
        riskLevel = RiskLevelEnum.HIGH,
        recordBody = true
    )
    @RequiresPermission(value = ["tenant:space:create"])
    fun batchCreate(@RequestBody body: tools.jackson.databind.JsonNode): BatchResultResp {
        // R3 §1.1 包键形态 {"items":[...]}；裸数组（旧形态）兼容读取
        val itemsNode = if (body.isArray) body else body.get("items")
            ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "批量创建请求体须为 {\"items\": [...]} 或裸数组")
        val request = SpaceBatchCreateReq(
            items = objectMapper.convertValue(
                itemsNode,
                objectMapper.typeFactory.constructCollectionType(List::class.java, SpaceCreateReq::class.java)
            )
        )
        val created = spaceService.batchCreateSpaces(request.items)
        return BatchResultResp.of(created)
    }

    /**
     * 批量删除空间（REST 标准 R3 §1.1 batch-delete 形态）
     *
     * POST /admv1/spaces/batch-delete
     */
    @PostMapping("/batch-delete")
    @Audited(
        type = AuditTypeEnum.DATA,
        action = AuditActionEnum.DELETE,
        module = "空间管理",
        description = "批量删除空间",
        targetType = "Space",
        riskLevel = RiskLevelEnum.HIGH
    )
    @RequiresPermission(value = ["tenant:space:delete"])
    fun batchDelete(@Valid @RequestBody request: SpaceBatchDeleteReq): BatchResultResp {
        request.uuids.forEach(::requireSpaceInternalId)
        spaceService.batchDeleteSpaces(request.uuids.map(::requireSpaceInternalId))
        return BatchResultResp.of(request.uuids)
    }

    /**
     * 旧形态（弃用窗口）：DELETE /admv1/spaces/batch（DELETE 携带 body）将在一个发布周期后移除（R3 §1.1 batch-delete）
     */
    @Deprecated("改用 POST /admv1/spaces/batch-delete，本路径将在一个发布周期后移除")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @DeleteMapping("/batch")
    @Audited(
        type = AuditTypeEnum.DATA,
        action = AuditActionEnum.DELETE,
        module = "空间管理",
        description = "批量删除空间（DELETE 携带 body，已弃用）",
        targetType = "Space",
        riskLevel = RiskLevelEnum.HIGH
    )
    @RequiresPermission(value = ["tenant:space:delete"])
    fun batchDeleteLegacy(@RequestBody ids: List<String>) {
        batchDelete(SpaceBatchDeleteReq(uuids = ids))
    }

    // ========== 软删除/恢复 ==========

    @PutMapping("/{id}/soft-delete")
    @Audited(
        type = AuditTypeEnum.DATA,
        action = AuditActionEnum.UPDATE,
        module = "空间管理",
        description = "软删除空间",
        targetType = "Space",
        targetId = "#id",
        riskLevel = RiskLevelEnum.HIGH
    )
    @RequiresPermission(value = ["tenant:space:update"])
    fun softDelete(@PathVariable("id") id: String) {
        spaceService.softDeleteSpace(requireSpaceInternalId(id))
    }

    @PostMapping("/{id}/restore")
    @Audited(
        type = AuditTypeEnum.DATA,
        action = AuditActionEnum.UPDATE,
        module = "空间管理",
        description = "恢复空间",
        targetType = "Space",
        targetId = "#id",
        riskLevel = RiskLevelEnum.MEDIUM
    )
    @RequiresPermission(value = ["tenant:space:update"])
    fun restore(@PathVariable("id") id: String) {
        spaceService.restoreSpace(requireSpaceInternalId(id))
    }


    /**
     * 旧形态（弃用窗口）：恢复空间（PUT 形态）将在一个发布周期后移除（REST 标准：状态迁移一律 POST）
     */
    @Deprecated("改用 POST /admv1/spaces/{id}/restore，本路径将在一个发布周期后移除")
    @PutMapping("/{id}/restore")
    @RequiresPermission(value = ["tenant:space:update"])
    fun restoreLegacy(@PathVariable("id") id: String) {
        restore(id)
    }

    // ========== 状态管理 ==========

    @GetMapping("/{id}/status")
    fun getStatus(@PathVariable("id") id: String): SpaceStatusInfo {
        val status = spaceService.getSpaceStatus(requireSpaceInternalId(id))
        val statusEnum = SpaceStatusEnum.valueOf(status)
        return SpaceStatusInfo(
            status = status,
            isActive = statusEnum.isActive(),
            isSuspended = statusEnum.isSuspended(),
            isDisabled = statusEnum.isDisabled()
        )
    }

    @PostMapping("/{id}/transition")
    @Audited(
        type = AuditTypeEnum.DATA,
        action = AuditActionEnum.UPDATE,
        module = "空间管理",
        description = "空间状态转换",
        targetType = "Space",
        targetId = "#id",
        riskLevel = RiskLevelEnum.MEDIUM,
        recordBody = true
    )
    @RequiresPermission(value = ["tenant:space:update"])
    fun transitionTo(@PathVariable("id") id: String, @RequestBody request: TransitionReq): SpaceResp {
        return spaceService.transitionSpace(requireSpaceInternalId(id), request.targetStatus.name)
    }

    @GetMapping("/{id}/can-transition")
    @Operation(summary = "检查状态转换", description = "检查空间状态是否可以转换为目标状态")
    fun canTransitionTo(
        @PathVariable("id") id: String,
        @RequestParam targetStatus: String
    ): Boolean {
        return spaceService.canTransition(requireSpaceInternalId(id), targetStatus)
    }

    // ========== 高级查询 ==========

    @PostMapping("/search")
    @RequiresPermission(value = ["tenant:space:view"])
    @Operation(summary = "高级搜索空间", description = "支持关键词、类型、状态等多条件组合查询")
    @Deprecated("POST 读碎片；改用 GET /admv1/spaces?q=&filter=(RSQL)。一个发布周期后移除")
    fun search(@RequestBody query: SpaceQuery): PageResult<SpaceResp> {
        val tenantId = requireCurrentTenantId()
        return spaceService.searchSpaces(tenantId.toLongOrNull() ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的租户ID"), query)
    }

    @GetMapping("/type/{type}")
    fun listByType(@PathVariable("type") type: String): PageResult<SpaceResp> {
        val tenantId = requireCurrentTenantId()
        return (spaceService.listByType(tenantId.toLongOrNull() ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的租户ID"), type)).toPageAll()
    }

    @GetMapping("/status/{status}")
    fun listByStatus(@PathVariable("status") status: String): PageResult<SpaceResp> {
        val tenantId = requireCurrentTenantId()
        return (spaceService.listByStatus(tenantId.toLongOrNull() ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的租户ID"), status)).toPageAll()
    }

    // ========== 统计分析 ==========

    /**
     * 获取本租户空间统计
     *
     * GET /tenant/spaces/statistics
     */
    @GetMapping("/statistics")
    fun getStatistics(): Map<String, Any> {
        val tenantId = requireCurrentTenantId()
        return spaceService.getStatistics(tenantId.toLongOrNull() ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的租户ID"))
    }

    // ========== 请求数据类 ==========

    data class TransitionReq(
        val targetStatus: SpaceStatusEnum
    )

    // ========== 响应数据类 ==========

    /**
     * 空间状态信息
     */
    data class SpaceStatusInfo(
        val status: String,
        val isActive: Boolean,
        val isSuspended: Boolean,
        val isDisabled: Boolean
    )
}
