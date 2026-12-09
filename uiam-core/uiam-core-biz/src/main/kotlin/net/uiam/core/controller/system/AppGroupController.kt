package net.uiam.core.controller.system

import net.uiam.authz.annotation.RequiresPermission
import net.uiam.core.controller.BaseController
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.jooq.extension.PageRequests
import tech.zhenbei.unilibs.jooq.rsql.RsqlFilters
import net.uiam.core.domain.req.AppGroupCreateReq
import net.uiam.core.domain.req.AppGroupUpdateReq
import net.uiam.core.domain.resp.AppGroupResp
import net.uiam.core.repository.AppGroupRepository
import net.uiam.core.search.AppGroupRsqlFilterAdapter
import net.uiam.core.service.application.IAppGroupService
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.web.bind.annotation.*

@Tag(name = "📦 应用分组", description = "应用分组管理")
@RestController
@RequestMapping("/admv1/app-groups")
open class AppGroupController(
    private val appGroupService: IAppGroupService,
    private val appGroupRepository: AppGroupRepository,
) : BaseController() {

    @Operation(summary = "查询应用分组列表（分页）", description = "标准参数：q(关键词)/filter(RSQL)/sort/page/size；" +
        "page_num/page_size/keyword/status 为兼容旧参数，与标准参数合并而非互斥")
    @GetMapping
    open fun list(
        @RequestParam(required = false) q: String?,
        @RequestParam(required = false) filter: String?,
        @RequestParam(required = false) sort: String?,
        @RequestParam(required = false) page: Long?,
        @RequestParam(required = false) size: Long?,
        @RequestParam(value = "page_num", defaultValue = "1") pageNum: Long,
        @RequestParam(value = "page_size", defaultValue = "20") pageSize: Long,
        @RequestParam(required = false) keyword: String?,
        @RequestParam(required = false) status: Int?,
    ): PageResult<AppGroupResp> {
        val tenantId = net.uiam.core.context.UserContext.requireTenantId()
        // legacy 单值参数并入标准 filter（合并不拒绝）
        val effectiveFilter = RsqlFilters.merge(
            filter,
            listOf(
                status?.let { "status==$it" }
            )
        )
        val extra = listOfNotNull(
            AppGroupRsqlFilterAdapter.parse(effectiveFilter),
            AppGroupRsqlFilterAdapter.keyword(q ?: keyword)
        ).reduceOrNull { acc, next -> acc.and(next) }
        val pageResult = appGroupRepository.pageAppGroupsByFilter(
            tenantId = tenantId,
            extraCondition = extra,
            orderBy = AppGroupRsqlFilterAdapter.sort(sort),
            pageNum = PageRequests.clampPage(page ?: pageNum),
            pageSize = PageRequests.clampSize(size ?: pageSize)
        )
        return PageResult.of(
            pageResult.data.map { it.toResp() },
            pageResult.pagination.total,
            pageResult.pagination.page,
            pageResult.pagination.size
        )
    }

    private fun net.uiam.core.domain.entity.AppGroupEntity.toResp() = AppGroupResp(
        id = this.uuid, internalId = this.id,
        name = this.name, code = this.code, description = this.description,
        status = this.status, createdAt = this.createdAt, updatedAt = this.updatedAt,
    )

    @Operation(summary = "查询应用分组详情")
    @GetMapping("/{id}")
    open fun get(@PathVariable("id") id: String): AppGroupResp {
        return appGroupService.getByUuid(id)
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "应用分组不存在: $id")
    }

    @Operation(summary = "创建应用分组")
    @PostMapping
    @RequiresPermission(value = ["tenant:app_group:create"])
    open fun create(@RequestBody req: AppGroupCreateReq): AppGroupResp {
        val tenantId = net.uiam.core.context.UserContext.requireTenantId()
        return appGroupService.create(tenantId, req)
    }

    @Operation(summary = "更新应用分组")
    @PutMapping("/{id}")
    @RequiresPermission(value = ["tenant:app_group:update"])
    open fun update(@PathVariable("id") id: String, @RequestBody req: AppGroupUpdateReq): AppGroupResp {
        return appGroupService.update(id, req)
    }

    @Operation(summary = "删除应用分组")
    @DeleteMapping("/{id}")
    @RequiresPermission(value = ["tenant:app_group:delete"])
    open fun delete(@PathVariable("id") id: String): Map<String, Any> {
        appGroupService.delete(id)
        return mapOf("deleted" to true)
    }
}
