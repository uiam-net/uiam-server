package net.uiam.core.controller.system

import tech.zhenbei.unilibs.rest.pagination.toPageAll
import net.uiam.core.controller.BaseController
import tech.zhenbei.unilibs.rest.pagination.PageResult
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.query.ConfigPageQuery
import net.uiam.core.domain.query.CacheRefreshQuery
import net.uiam.core.domain.req.BatchSetTenantConfigReq
import net.uiam.core.domain.req.TenantConfigSetReq
import net.uiam.core.domain.resp.TenantConfigResp
import net.uiam.core.exception.throwError
import net.uiam.core.search.TenantConfigRsqlFilterAdapter
import net.uiam.core.service.impl.system.TenantConfigServiceImpl
import net.uiam.core.service.system.ITenantService
import net.uiam.core.service.authz.IRoleCheckService
import net.uiam.core.util.SecurityUtils
import tech.zhenbei.unilibs.jooq.extension.PageRequests
import tech.zhenbei.unilibs.jooq.rsql.RsqlFilters
import net.uiam.authz.annotation.RequiresPermission
import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.Parameter
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.http.HttpStatus
import org.springframework.web.bind.annotation.*
import jakarta.validation.Valid

/**
 * 管理端 - 租户配置管理 Controller
 *
 * 提供管理端管理租户配置的 API：
 * - 配置 CRUD 操作
 * - 配置缓存管理
 * - 批量配置操作
 *
 * 路径前缀：/sysv1/tenant-configs
 *
 * @author UIAM Team
 * @since 2026-02-08
 */
@Tag(name = "⚙️ 租户配置管理", description = "管理端租户配置 CRUD、缓存管理、批量操作")
@RestController
@RequestMapping("/sysv1/tenant-configs")
class TenantConfigController(
    private val tenantConfigService: TenantConfigServiceImpl,
    private val sysTenantService: ITenantService,
    private val roleCheckService: IRoleCheckService
) : BaseController() {

    private fun requireSystemAdmin() {
        if (!roleCheckService.isSystemAdmin()) {
            throw org.springframework.security.access.AccessDeniedException("仅系统管理员可执行此操作")
        }
    }

    // ========== 配置查询 ==========

    /**
     * 分页查询租户配置（统一查询标准）
     *
     * 标准参数：q(关键词)/filter(RSQL)/sort/page/size；
     * `tenantId` 保持 legacy 参数（系统管理员语义，绝不进 filter selector 白名单），
     * page_num/page_size 为兼容旧参数，与标准参数合并而非互斥。
     *
     * GET /sysv1/tenant-configs?tenantId={tenantId}&pageNum=1&pageSize=20
     */
    @GetMapping
    @Operation(summary = "分页查询租户配置", description = "分页查询指定租户的配置列表（q/filter/sort 标准参数 + 兼容旧参数）")
    fun pageConfigs(
        query: ConfigPageQuery,
        @RequestParam(required = false) q: String?,
        @RequestParam(required = false) filter: String?,
        @RequestParam(required = false) sort: String?,
        @RequestParam(required = false) page: Long?,
        @RequestParam(required = false) size: Long?
    ): PageResult<TenantConfigResp> {
        requireSystemAdmin()
        val tenantId = query.tenantId.toLongOrNull()
            ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的租户ID")
        val extra = listOfNotNull(
            TenantConfigRsqlFilterAdapter.parse(filter),
            TenantConfigRsqlFilterAdapter.keyword(q)
        ).reduceOrNull { acc, next -> acc.and(next) }
        return tenantConfigService.pageListByFilter(
            tenantId = tenantId,
            extraCondition = extra,
            orderBy = TenantConfigRsqlFilterAdapter.sort(sort),
            pageNum = PageRequests.clampPage(page ?: query.pageNum?.toLong()),
            pageSize = PageRequests.clampSize(size ?: query.pageSize?.toLong())
        )
    }

    /**
     * 获取单个配置值
     *
     * GET /sysv1/tenant-configs/{tenantId}/{key}
     */
    @GetMapping("/{tenantId}/{key}")
    @Operation(summary = "获取配置值", description = "获取指定租户的配置值")
    fun getConfig(
        @PathVariable @Parameter(description = "租户ID") tenantId: String,
        @PathVariable @Parameter(description = "配置键") key: String
    ): TenantConfigResp {
        requireSystemAdmin()
        return tenantConfigService.getEntity(tenantId.toLong(), key)
            ?: throw NoSuchElementException("配置不存在: tenantId=$tenantId, key=$key")
    }

    /**
     * 获取租户的所有配置
     *
     * GET /sysv1/tenant-configs/{tenantId}/all
     */
    @GetMapping("/{tenantId}/all")
    @Operation(summary = "获取所有配置", description = "获取指定租户的所有配置")
    fun getAllConfigs(
        @PathVariable @Parameter(description = "租户ID") tenantId: String
    ): Map<String, Any> {
        requireSystemAdmin()
        return tenantConfigService.getAll(tenantId.toLong())
    }

    /**
     * 按分组获取配置
     *
     * GET /sysv1/tenant-configs/{tenantId}/group/{group}
     */
    @GetMapping("/{tenantId}/group/{group}")
    @Operation(summary = "按分组获取配置", description = "获取指定租户和分组的配置")
    fun getConfigsByGroup(
        @PathVariable @Parameter(description = "租户ID") tenantId: String,
        @PathVariable @Parameter(description = "配置分组") group: String
    ): Map<String, Any> {
        requireSystemAdmin()
        return tenantConfigService.getByGroup(tenantId.toLong(), group)
    }

    /**
     * 获取公共配置列表
     *
     * GET /sysv1/tenant-configs/{tenantId}/public
     */
    @GetMapping("/{tenantId}/public")
    @Operation(summary = "获取公共配置", description = "获取可被前端读取的公共配置")
    fun getPublicConfigs(
        @PathVariable @Parameter(description = "租户ID") tenantId: String
    ): PageResult<TenantConfigResp> {
        requireSystemAdmin()
        return (tenantConfigService.getPublicConfigs(tenantId.toLong())).toPageAll()
    }

    // ========== 配置管理 ==========

    /**
     * 设置配置值
     *
     * POST /sysv1/tenant-configs/{tenantId}
     */
    @PostMapping("/{tenantId}")
    @RequiresPermission(value = ["system:tenant_config:update"])
    @Operation(summary = "设置配置值", description = "设置或更新指定租户的配置值")
    fun setConfig(
        @PathVariable @Parameter(description = "租户ID") tenantId: String,
        @Valid @RequestBody request: TenantConfigSetReq
    ): TenantConfigResp {
        requireSystemAdmin()
        return tenantConfigService.set(
            tenantId.toLongOrNull() ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的租户ID"),
            request.key,
            request.value,
            request.description,
            request.dataType,
            null
        )
    }

    /**
     * 批量设置配置
     *
     * POST /sysv1/tenant-configs/{tenantId}/batch
     */
    @PostMapping("/{tenantId}/batch")
    @RequiresPermission(value = ["system:tenant_config:update"])
    @Operation(summary = "批量设置配置", description = "批量为指定租户设置配置")
    fun setConfigsBatch(
        @PathVariable @Parameter(description = "租户ID") tenantId: String,
        @Valid @RequestBody request: BatchSetTenantConfigReq
    ): Int {
        requireSystemAdmin()
        val configMap = request.configs.associate { it.key to it.value }
        val tenantIdLong = tenantId.toLongOrNull() ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的租户ID")
        tenantConfigService.setBatch(tenantIdLong, configMap, null)
        return request.configs.size
    }

    /**
     * 删除配置
     *
     * DELETE /sysv1/tenant-configs/{tenantId}/{key}
     */
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @DeleteMapping("/{tenantId}/{key}")
    @RequiresPermission(value = ["system:tenant_config:update"])
    @Operation(summary = "删除配置", description = "删除指定租户的配置")
    fun deleteConfig(
        @PathVariable @Parameter(description = "租户ID") tenantId: String,
        @PathVariable @Parameter(description = "配置键") key: String
    ) {
        requireSystemAdmin()
        tenantConfigService.delete(tenantId.toLongOrNull() ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的租户ID"), key, null)
    }

    // ========== 缓存管理 ==========

    /**
     * 刷新配置缓存
     *
     * POST /sysv1/tenant-configs/{tenantId}/cache/refresh
     */
    @PostMapping("/{tenantId}/cache/refresh")
    @RequiresPermission(value = ["system:tenant_config:update"])
    @Operation(summary = "刷新配置缓存", description = "刷新指定租户的配置缓存")
    fun refreshCache(
        @PathVariable @Parameter(description = "租户ID") tenantId: String,
        query: CacheRefreshQuery
    ) {
        requireSystemAdmin()
        tenantConfigService.refreshCache(tenantId.toLongOrNull() ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的租户ID"), query.key)
    }
}
