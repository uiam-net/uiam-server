package net.uiam.core.controller.system

import net.uiam.authz.annotation.RequiresPermission
import net.uiam.core.controller.BaseController
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.jooq.extension.PageRequests
import tech.zhenbei.unilibs.jooq.rsql.RsqlFilters
import net.uiam.core.domain.req.IdentitySourceCreateReq
import net.uiam.core.domain.req.IdentitySourceUpdateReq
import net.uiam.core.domain.resp.IdentitySourceResp
import net.uiam.core.repository.IdentitySourceRepository
import net.uiam.core.search.IdentitySourceRsqlFilterAdapter
import net.uiam.core.service.identity.IIdentitySourceService
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.web.bind.annotation.*

/**
 * 身份源管理 Controller
 *
 * 提供身份源的 CRUD 接口（系统管理员使用）。
 *
 * @author UIAM Team
 */
@Tag(name = "🔗 身份源管理", description = "LDAP/AD/SAML/OIDC/钉钉/企微/飞书等外部身份源管理")
@RestController
@RequestMapping("/sysv1/identity-sources")
open class IdentitySourceController(
    private val identitySourceService: IIdentitySourceService,
    private val identitySourceRepository: IdentitySourceRepository,
) : BaseController() {

    @Operation(summary = "查询身份源列表（分页）", description = "标准参数：q(关键词)/filter(RSQL)/sort/page/size；" +
        "page_num/page_size/keyword/type 为兼容旧参数，与标准参数合并而非互斥")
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
        @RequestParam(required = false) type: String?,
    ): PageResult<IdentitySourceResp> {
        val tenantId = requireTenantId()
        // legacy 单值参数并入标准 filter（合并不拒绝）
        val effectiveFilter = RsqlFilters.merge(
            filter,
            listOf(
                type?.takeIf { it.isNotBlank() }?.let { "type==$it" }
            )
        )
        val extra = listOfNotNull(
            IdentitySourceRsqlFilterAdapter.parse(effectiveFilter),
            IdentitySourceRsqlFilterAdapter.keyword(q ?: keyword)
        ).reduceOrNull { acc, next -> acc.and(next) }
        val pageResult = identitySourceRepository.pageIdentitySourcesByFilter(
            tenantId = tenantId,
            extraCondition = extra,
            orderBy = IdentitySourceRsqlFilterAdapter.sort(sort),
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

    private fun net.uiam.core.domain.entity.IdentitySourceEntity.toResp(): IdentitySourceResp {
        return IdentitySourceResp(
            id = this.uuid,
            internalId = this.id,
            name = this.name,
            type = this.type,
            code = this.code,
            status = this.status,
            config = this.config,
            syncEnabled = this.syncEnabled,
            lastSyncedAt = this.lastSyncedAt,
            createdAt = this.createdAt,
            updatedAt = this.updatedAt,
        )
    }

    @Operation(summary = "查询身份源详情")
    @GetMapping("/{id}")
    open fun get(@PathVariable("id") id: String): IdentitySourceResp {
        return identitySourceService.getByUuid(id)
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "身份源不存在: $id")
    }

    @Operation(summary = "创建身份源")
    @PostMapping
    @RequiresPermission(value = ["system:identity_source:create"])
    open fun create(@RequestBody req: IdentitySourceCreateReq): IdentitySourceResp {
        requireGenericSource(req.type)
        val tenantId = requireTenantId()
        return identitySourceService.create(tenantId, req)
    }

    @Operation(summary = "更新身份源")
    @PutMapping("/{id}")
    @RequiresPermission(value = ["system:identity_source:update"])
    open fun update(
        @PathVariable("id") id: String,
        @RequestBody req: IdentitySourceUpdateReq,
    ): IdentitySourceResp {
        requireGenericSource(identitySourceRepository.findByUuid(id)?.type)
        return identitySourceService.update(id, req)
    }

    @Operation(summary = "删除身份源")
    @DeleteMapping("/{id}")
    @RequiresPermission(value = ["system:identity_source:delete"])
    open fun delete(@PathVariable("id") id: String): Map<String, Any> {
        requireGenericSource(identitySourceRepository.findByUuid(id)?.type)
        identitySourceService.delete(id)
        return mapOf("deleted" to true)
    }

    private fun requireGenericSource(type: String?) {
        if (type.equals(IdentitySourceRepository.SOURCE_TYPE_SCIM, ignoreCase = true)) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "请在租户身份源管理入口 /admv1/identity-sources 管理 SCIM 来源")
        }
    }

    private fun requireTenantId(): Long {
        return net.uiam.core.context.UserContext.requireTenantId()
    }
}
