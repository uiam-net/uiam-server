package net.uiam.core.controller.system

import tech.zhenbei.unilibs.rest.pagination.toPageAll
import net.uiam.core.controller.BaseController
import net.uiam.core.domain.convert.toTenantStatistics
import net.uiam.core.domain.entity.TenantEntity
import net.uiam.core.domain.entity.toResp
import net.uiam.core.domain.enums.TenantStatusEnum
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.jooq.extension.PageRequests
import net.uiam.core.repository.TenantRepository
import net.uiam.core.search.TenantRsqlFilterAdapter
import net.uiam.core.domain.query.StatusTransitionQuery
import net.uiam.core.domain.query.TenantListQuery
import net.uiam.core.domain.query.TenantQuery
import net.uiam.core.domain.req.*
import net.uiam.core.domain.resp.BatchResultResp
import net.uiam.core.domain.resp.TenantQuotaResp
import net.uiam.core.domain.resp.TenantResp
import net.uiam.core.domain.resp.TenantStatisticsResp
import net.uiam.core.service.system.ITenantService
import net.uiam.core.service.user.ISpaceService
import net.uiam.core.service.authz.IRoleCheckService
import net.uiam.core.util.SecurityUtils
import io.swagger.v3.oas.annotations.tags.Tag
import org.slf4j.LoggerFactory
import org.springframework.http.HttpStatus
import org.springframework.web.bind.annotation.*
import jakarta.validation.Valid
import net.uiam.authz.annotation.RequiresPermission

/**
 * 管理端 - 租户管理 Controller
 *
 * 提供系统管理员管理所有租户的API：
 * - 租户CRUD操作
 * - 租户状态管理
 * - 全局统计数据
 *
 * 路径前缀：/admv1/tenants
 *
 * @author UIAM Team
 * @since 2026-02-05
 */
@Tag(name = "🏢 租户管理", description = "系统管理员租户 CRUD、状态管理、全局统计")
@RestController
@RequestMapping("/sysv1/tenants")
class TenantController(
    private val sysTenantService: ITenantService,
    private val tenantRepository: TenantRepository,
    private val spaceService: ISpaceService,
    private val roleCheckService: IRoleCheckService
) : BaseController() {

    private fun requireSystemAdmin() {
        if (!roleCheckService.isSystemAdmin()) {
            throw org.springframework.security.access.AccessDeniedException("仅系统管理员可执行此操作")
        }
    }

    private fun requireTenant(uuid: String): TenantResp {
        return sysTenantService.getTenantByUuid(uuid)
            ?: throw NoSuchElementException("租户不存在: $uuid")
    }

    private fun requireTenantInternalId(uuid: String): Long {
        return requireTenant(uuid).internalId
            ?: throw IllegalStateException("租户内部ID缺失: $uuid")
    }

    private val logger = LoggerFactory.getLogger(TenantController::class.java)

    /**
     * 查询所有租户（分页，统一查询标准）
     *
     * 标准参数：q(名称/代码关键词) / filter(RSQL: code/name/status/expire_time/created_at...) /
     * sort(如 created_at,-name) / page / size；
     * TenantListQuery 的 page_num/page_size/keyword 为兼容旧参数，与标准参数合并而非互斥。
     */
    @GetMapping
    fun listTenants(
        query: TenantListQuery,
        @RequestParam(required = false) q: String?,
        @RequestParam(required = false) filter: String?,
        @RequestParam(required = false) sort: String?,
        @RequestParam(required = false) page: Long?,
        @RequestParam(required = false) size: Long?
    ): PageResult<TenantResp> {
        requireSystemAdmin()

        val extra = listOfNotNull(
            TenantRsqlFilterAdapter.parse(filter),
            TenantRsqlFilterAdapter.keyword(q ?: query.keyword)
        ).reduceOrNull { acc, next -> acc.and(next) }

        val result = tenantRepository.pageTenantsByFilter(
            extraCondition = extra,
            orderBy = TenantRsqlFilterAdapter.sort(sort),
            pageNum = PageRequests.clampPage(page ?: query.pageNum?.toLong()),
            pageSize = PageRequests.clampSize(size ?: query.pageSize?.toLong())
        )
        return PageResult.of(
            result.data.map(TenantEntity::toResp),
            result.pagination.total,
            result.pagination.page,
            result.pagination.size
        )
    }

    /**
     * 查询租户详情
     *
     * GET /system/tenants/{id}
     */
    @GetMapping("/{id}")
    fun getTenant(@PathVariable("id") id: String): TenantResp {
        requireSystemAdmin()
        return requireTenant(id)
    }

    /**
     * 创建租户
     *
     * POST /system/tenants
     */
    @ResponseStatus(HttpStatus.CREATED)
    @PostMapping
    @RequiresPermission(value = ["system:tenant:create"])
    fun createTenant(@Valid @RequestBody request: TenantCreateReq): TenantResp {
        requireSystemAdmin()
        return sysTenantService.createTenant(request)
    }

    /**
     * 更新租户
     *
     * PUT /system/tenants/{id}
     */
    @PutMapping("/{id}")
    @RequiresPermission(value = ["system:tenant:update"])
    fun updateTenant(
        @PathVariable("id") id: String,
        @Valid @RequestBody request: TenantUpdateReq
    ): TenantResp {
        requireSystemAdmin()
        return sysTenantService.updateTenant(requireTenantInternalId(id), request)
    }

    /**
     * 删除租户
     *
     * DELETE /system/tenants/{id}
     */
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @DeleteMapping("/{id}")
    @RequiresPermission(value = ["system:tenant:delete"])
    fun deleteTenant(@PathVariable("id") id: String) {
        requireSystemAdmin()
        sysTenantService.deleteTenant(requireTenantInternalId(id))
    }

    /**
     * 暂停租户
     *
     * POST /system/tenants/{id}/suspend
     */
    @PostMapping("/{id}/suspend")
    @RequiresPermission(value = ["system:tenant:update"])
    fun suspendTenant(@PathVariable("id") id: String) {
        requireSystemAdmin()
        sysTenantService.updateTenantStatus(requireTenantInternalId(id), 0)
    }

    /**
     * 激活租户
     *
     * POST /system/tenants/{id}/activate
     */
    @PostMapping("/{id}/activate")
    @RequiresPermission(value = ["system:tenant:update"])
    fun activateTenant(@PathVariable("id") id: String) {
        requireSystemAdmin()
        sysTenantService.updateTenantStatus(requireTenantInternalId(id), 1)
    }

    /**
     * 获取全局租户统计
     *
     * GET /system/tenants/stats
     */
    @GetMapping("/stats")
    fun getTenantStats(): TenantStatisticsResp {
        requireSystemAdmin()
        return sysTenantService.getGlobalStats().toTenantStatistics()
    }

    // ========== 配额管理 ==========

    /**
     * 获取租户配额信息
     *
     * GET /system/tenants/{id}/quota
     */
    @GetMapping("/{id}/quota")
    fun getTenantQuota(@PathVariable("id") id: String): TenantQuotaResp {
        requireSystemAdmin()
        return sysTenantService.getTenantQuota(requireTenantInternalId(id))
    }

    /**
     * 调整租户配额
     *
     * PUT /system/tenants/{id}/quota
     */
    @PutMapping("/{id}/quota")
    @RequiresPermission(value = ["system:tenant:update"])
    fun adjustQuota(
        @PathVariable("id") id: String,
        @Valid @RequestBody request: TenantQuotaAdjustReq
    ): TenantResp {
        requireSystemAdmin()
        return sysTenantService.adjustQuota(requireTenantInternalId(id), request)
    }

    // ========== 租户续费 ==========

    /**
     * 续费租户
     *
     * POST /system/tenants/{id}/renew
     */
    @PostMapping("/{id}/renew")
    @RequiresPermission(value = ["system:tenant:renew"])
    fun renewTenant(
        @PathVariable("id") id: String,
        @Valid @RequestBody request: TenantRenewReq
    ): TenantResp {
        requireSystemAdmin()
        return sysTenantService.renewTenant(requireTenantInternalId(id), request)
    }

    /**
     * 检查租户是否已过期
     *
     * GET /system/tenants/{id}/expired
     */
    @GetMapping("/{id}/expired")
    fun isExpired(@PathVariable("id") id: String): Boolean {
        requireSystemAdmin()
        return sysTenantService.isTenantExpired(requireTenantInternalId(id))
    }

    // ========== 模式切换（暂未实现）==========
    // TODO: 实现租户模式切换功能
    /*
    @PostMapping("/{id}/switch-mode")
    fun switchMode(@PathVariable("id") id: String, @Valid @RequestBody request: ModeSwitchReq): TenantResp {
        val defaultSpace = spaceService.getByCode(id, "default") ?: throwError(ErrorCodeEnum.SPACE_NOT_FOUND, "租户的默认空间不存在: $id")
        spaceService.switchMode(defaultSpace.id!!, request)
        return sysTenantService.getTenantById(id.toLong()) ?: throwError(ErrorCodeEnum.TENANT_NOT_FOUND, "租户不存在: $id")
    }

    @GetMapping("/{id}/mode")
    fun getTenantMode(@PathVariable("id") id: String): TenantModeInfo {
        val defaultSpace = spaceService.getByCode(id, "default") ?: throwError(ErrorCodeEnum.SPACE_NOT_FOUND, "租户的默认空间不存在: $id")
        val mode = spaceService.getMode(defaultSpace.id!!) ?: throwError(ErrorCodeEnum.SPACE_NOT_FOUND, "无法获取空间模式")
        return TenantModeInfo(mode = mode.code, description = mode.description)
    }

    data class TenantModeInfo(val mode: String, val description: String)
    */

    // ========== 核心功能 ==========

    /**
     * 根据代码查询租户
     *
     * GET /system/tenants/code/{code}
     */
    @GetMapping("/code/{code}")
    fun getTenantByCode(@PathVariable("code") code: String): TenantResp {
        requireSystemAdmin()
        return sysTenantService.getTenantByCode(code)
            ?: throw NoSuchElementException("租户不存在: $code")
    }

    /**
     * 软删除租户
     *
     * PUT /system/tenants/{id}/soft-delete
     */
    @PutMapping("/{id}/soft-delete")
    @RequiresPermission(value = ["system:tenant:update"])
    fun softDeleteTenant(@PathVariable("id") id: String) {
        requireSystemAdmin()
        sysTenantService.softDeleteTenant(requireTenantInternalId(id), null)
    }

    /**
     * 恢复已软删除的租户
     *
     * PUT /system/tenants/{id}/restore
     */
    @PostMapping("/{id}/restore")
    @RequiresPermission(value = ["system:tenant:update"])
    fun restoreTenant(@PathVariable("id") id: String): TenantResp {
        requireSystemAdmin()
        sysTenantService.restoreTenant(requireTenantInternalId(id), null)
        return requireTenant(id)
    }

    /**
     * 旧形态（弃用窗口）：恢复租户（PUT 形态）将在一个发布周期后移除（REST 标准：状态迁移一律 POST）
     */
    @Deprecated("改用 POST /sysv1/tenants/{id}/restore，本路径将在一个发布周期后移除")
    @PutMapping("/{id}/restore")
    @RequiresPermission(value = ["system:tenant:update"])
    fun restoreTenantLegacy(@PathVariable("id") id: String): TenantResp {
        return restoreTenant(id)
    }

    // ========== 批量操作 ==========

    /**
     * 批量删除租户（REST 标准 R3 §1.1 batch-delete 形态）
     *
     * POST /sysv1/tenants/batch-delete
     */
    @PostMapping("/batch-delete")
    @RequiresPermission(value = ["system:tenant:delete"])
    fun batchDeleteTenants(@Valid @RequestBody request: TenantBatchDeleteReq): BatchResultResp {
        requireSystemAdmin()
        return sysTenantService.batchDeleteTenants(request)
    }

    /**
     * 批量更新租户状态（REST 标准 R3 §1.1 batch-update 形态）
     *
     * POST /sysv1/tenants/batch-update
     */
    @PostMapping("/batch-update")
    @RequiresPermission(value = ["system:tenant:update"])
    fun batchUpdateTenantStatus(@Valid @RequestBody request: TenantStatusBatchUpdateReq): BatchResultResp {
        requireSystemAdmin()
        return sysTenantService.batchUpdateTenantStatus(request)
    }

    /**
     * 旧形态（弃用窗口）：POST /sysv1/tenants/batch/delete 将在一个发布周期后移除（R3 §1.1 batch-delete）
     */
    @Deprecated("改用 POST /sysv1/tenants/batch-delete，本路径将在一个发布周期后移除")
    @PostMapping("/batch/delete")
    @RequiresPermission(value = ["system:tenant:delete"])
    fun batchDeleteTenantsLegacy(@Valid @RequestBody request: TenantBatchDeleteReq): BatchResultResp {
        return batchDeleteTenants(request)
    }

    /**
     * 旧形态（弃用窗口）：POST /sysv1/tenants/batch/update-status 将在一个发布周期后移除（R3 §1.1 batch-update）
     */
    @Deprecated("改用 POST /sysv1/tenants/batch-update，本路径将在一个发布周期后移除")
    @PostMapping("/batch/update-status")
    @RequiresPermission(value = ["system:tenant:update"])
    fun batchUpdateTenantStatusLegacy(@Valid @RequestBody request: TenantStatusBatchUpdateReq): BatchResultResp {
        return batchUpdateTenantStatus(request)
    }

    // ========== 状态管理 ==========

    /**
     * 检查是否可以转换到目标状态
     *
     * GET /sysv1/tenants/{id}/can-transition?targetStatus=ACTIVE
     */
    @GetMapping("/{id}/can-transition")
    fun canTransitionTo(
        @PathVariable("id") id: String,
        query: StatusTransitionQuery
    ): TransitionCheckResult {
        requireSystemAdmin()
        val tenantId = requireTenantInternalId(id)
        val targetStatus = TenantStatusEnum.valueOf(query.targetStatus)
        val canTransition = sysTenantService.canTransitionTo(tenantId, targetStatus)
        return TransitionCheckResult(
            canTransition = canTransition,
            currentStatus = sysTenantService.getTenantStatus(tenantId)?.name ?: "UNKNOWN",
            targetStatus = targetStatus.name
        )
    }

    /**
     * 状态转换检查结果
     */
    data class TransitionCheckResult(
        val canTransition: Boolean,
        val currentStatus: String,
        val targetStatus: String
    )

    /**
     * 执行状态转换
     *
     * POST /system/tenants/{id}/transition
     */
    @PostMapping("/{id}/transition")
    @RequiresPermission(value = ["system:tenant:update"])
    fun transitionTo(
        @PathVariable("id") id: String,
        @Valid @RequestBody request: TenantStatusTransitionReq
    ) {
        requireSystemAdmin()
        sysTenantService.transitionTo(requireTenantInternalId(id), request, null)
    }

    /**
     * 获取租户当前状态（枚举）
     *
     * GET /system/tenants/{id}/status-enum
     */
    @GetMapping("/{id}/status-enum")
    fun getTenantStatus(@PathVariable("id") id: String): TenantStatusInfo {
        requireSystemAdmin()
        val status = sysTenantService.getTenantStatus(requireTenantInternalId(id))
            ?: throw NoSuchElementException("租户不存在: $id")
        return TenantStatusInfo(
            status = status.name,
            isActive = status.isActive(),
            isSuspended = status.isSuspended(),
            isExpired = status.isExpired()
        )
    }

    /**
     * 租户状态信息
     */
    data class TenantStatusInfo(
        val status: String,
        val isActive: Boolean,
        val isSuspended: Boolean,
        val isExpired: Boolean
    )

    // ========== 高级查询 ==========

    /**
     * 高级搜索租户
     *
     * POST /system/tenants/search
     */
    @PostMapping("/search")
    @RequiresPermission(value = ["system:tenant:list"])
    @Deprecated("POST 读碎片；改用 GET /sysv1/tenants?q=&filter=(RSQL)。一个发布周期后移除")
    fun searchTenants(@RequestBody query: TenantQuery): PageResult<TenantResp> {
        requireSystemAdmin()
        return sysTenantService.searchTenants(query)
    }

    /**
     * 根据状态查询租户列表
     *
     * GET /system/tenants/by-status/{status}
     */
    @GetMapping("/by-status/{status}")
    @Deprecated("路径嵌值读碎片；改用 GET /sysv1/tenants?filter=status==<value>。一个发布周期后移除")
    fun listTenantsByStatus(@PathVariable("status") status: TenantStatusEnum): PageResult<TenantResp> {
        requireSystemAdmin()
        return (sysTenantService.listTenantsByStatus(status)).toPageAll()
    }

    // ========== 统计分析 ==========

    /**
     * 获取租户统计信息（详细版本）
     *
     * GET /system/tenants/statistics
     */
    @GetMapping("/statistics")
    fun getTenantStatistics(): TenantStatisticsResp {
        requireSystemAdmin()
        return sysTenantService.getTenantStatistics()
    }
}
