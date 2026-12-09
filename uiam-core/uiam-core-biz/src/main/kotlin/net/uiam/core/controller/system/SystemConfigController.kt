package net.uiam.core.controller.system

import tech.zhenbei.unilibs.rest.pagination.toPageAll
import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.http.HttpStatus
import org.springframework.web.bind.annotation.*
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.core.controller.BaseController
import net.uiam.core.domain.entity.SystemConfigEntity
import net.uiam.core.search.SystemConfigRsqlFilterAdapter
import net.uiam.core.service.CreateSystemConfigReq
import net.uiam.core.service.ISystemConfigService
import net.uiam.core.service.SystemConfigQuery
import net.uiam.core.service.UpdateSystemConfigReq
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.rest.pagination.map
import tech.zhenbei.unilibs.jooq.extension.PageRequests
import tech.zhenbei.unilibs.jooq.rsql.RsqlFilters
import java.time.OffsetDateTime

/**
 * 系统配置管理 Controller
 *
 * 路由策略：
 * - /sysv1/configs —— 系统级配置管理（系统租户上下文）
 * - /admv1/configs —— 租户/空间级配置管理
 * Service 内部根据 RequestContext 自动区分作用域。
 *
 * @author UIAM Team
 */
@Tag(name = "⚙️ 系统配置中心", description = "运行时可热更新的 KV 配置管理")
@RestController
class SystemConfigController(
    private val systemConfigService: ISystemConfigService
) : BaseController() {

    // ============================ 系统级（/sysv1/configs） ============================

    @Operation(summary = "分页查询配置", description = "标准参数：q(关键词)/filter(RSQL)/sort/page/size；" +
        "category/keyword/status/pageNum/pageSize（SystemConfigQuery 既有字段）为兼容旧参数，与标准参数合并而非互斥")
    @GetMapping("/sysv1/configs", "/admv1/configs")
    fun page(
        query: SystemConfigQuery,
        @RequestParam(required = false) q: String?,
        @RequestParam(required = false) filter: String?,
        @RequestParam(required = false) sort: String?,
        @RequestParam(required = false) page: Long?,
        @RequestParam(required = false) size: Long?
    ): PageResult<SystemConfigResp> {
        // legacy 单值参数并入标准 filter（合并不拒绝）
        val effectiveFilter = RsqlFilters.merge(
            filter,
            listOf(
                query.category?.takeIf { it.isNotBlank() }?.let { "category==$it" },
                query.status?.let { "status==$it" }
            )
        )
        val extra = listOfNotNull(
            SystemConfigRsqlFilterAdapter.parse(effectiveFilter),
            SystemConfigRsqlFilterAdapter.keyword(q ?: query.keyword)
        ).reduceOrNull { acc, next -> acc.and(next) }
        return systemConfigService.pageByFilter(
            extraCondition = extra,
            orderBy = SystemConfigRsqlFilterAdapter.sort(sort),
            pageNum = PageRequests.clampPage(page ?: query.pageNum),
            pageSize = PageRequests.clampSize(size ?: query.pageSize)
        ).map(SystemConfigEntity::toResp)
    }

    @Operation(summary = "按分类列出配置")
    @GetMapping("/sysv1/configs/category/{category}", "/admv1/configs/category/{category}")
    fun listByCategory(@PathVariable category: String): PageResult<SystemConfigResp> {
        return (systemConfigService.listByCategory(category).map(SystemConfigEntity::toResp)).toPageAll()
    }

    @Operation(summary = "配置详情")
    @GetMapping("/sysv1/configs/{id}", "/admv1/configs/{id}")
    fun getById(@PathVariable id: String): SystemConfigResp {
        return systemConfigService.getByUuid(id).toResp()
    }

    @Operation(summary = "按 key 查询配置值")
    @GetMapping("/sysv1/configs/key/{key}", "/admv1/configs/key/{key}")
    fun getByKey(@PathVariable key: String): SystemConfigResp? {
        return systemConfigService.getByKey(key)?.toResp()
    }

    @Operation(summary = "创建配置")
    @ResponseStatus(HttpStatus.CREATED)
    @PostMapping("/sysv1/configs", "/admv1/configs")
    @RequiresPermission(value = ["system:config:create", "tenant:config:create"])
    fun create(@RequestBody req: CreateSystemConfigReq): SystemConfigResp {
        return systemConfigService.create(req).toResp()
    }

    @Operation(summary = "更新配置")
    @PutMapping("/sysv1/configs/{id}", "/admv1/configs/{id}")
    @RequiresPermission(value = ["system:config:update", "tenant:config:update"])
    fun update(@PathVariable id: String, @RequestBody req: UpdateSystemConfigReq): SystemConfigResp {
        return systemConfigService.update(requireInternalId(id), req).toResp()
    }

    @Operation(summary = "删除配置")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @DeleteMapping("/sysv1/configs/{id}", "/admv1/configs/{id}")
    @RequiresPermission(value = ["system:config:delete", "tenant:config:delete"])
    fun delete(@PathVariable id: String) {
        systemConfigService.delete(requireInternalId(id))
    }

    private fun requireInternalId(uuid: String): Long =
        systemConfigService.getByUuid(uuid).id ?: throw IllegalStateException("配置内部ID缺失: $uuid")
}

/**
 * 系统配置响应
 */
data class SystemConfigResp(
    /** 配置 uuid（对外唯一标识） */
    val id: String,
    val category: String,
    val configKey: String?,
    val configValue: String?,
    val valueType: String,
    val description: String?,
    val isSystem: Int,
    val visible: Int,
    val status: Int,
    val updatedAt: OffsetDateTime?
)

fun SystemConfigEntity.toResp(): SystemConfigResp = SystemConfigResp(
    id = uuid!!,
    category = category,
    configKey = configKey,
    configValue = configValue,
    valueType = valueType,
    description = description,
    isSystem = isSystem,
    visible = visible,
    status = status,
    updatedAt = updatedAt
)
