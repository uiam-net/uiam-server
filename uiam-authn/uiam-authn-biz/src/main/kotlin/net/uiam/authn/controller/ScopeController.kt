package net.uiam.authn.controller

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.security.access.prepost.PreAuthorize
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.PutMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController
import net.uiam.audit.annotation.Audited
import net.uiam.audit.domain.enums.AuditActionEnum
import net.uiam.audit.domain.enums.AuditTypeEnum
import net.uiam.audit.domain.enums.RiskLevelEnum
import net.uiam.authn.domain.req.ScopeCreateReq
import net.uiam.authn.domain.req.ScopeUpdateReq
import net.uiam.authn.domain.resp.ScopeResp
import net.uiam.authn.service.IScopeAdminService
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.core.context.UserContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.jooq.extension.PageRequests
import tech.zhenbei.unilibs.jooq.rsql.RsqlFilters

/**
 * Scope 目录管理控制器（integration-scenarios 038/054）
 *
 * 提供 scope 的注册/列表/详情/更新/启停：应用 allowed_scopes 的治理载体。
 * 平台预置 scope（tenant 0）各租户可见只读；租户自建 scope 全生命周期可管。
 *
 * 路径前缀：/admv1/scopes
 *
 * @author UIAM Team
 */
@Tag(name = "🔐 Scope 目录", description = "scope 注册、启停与查询（应用 allowed_scopes 的治理载体）")
@RestController
@RequestMapping("/admv1/scopes")
@PreAuthorize("hasAnyAuthority('ROLE_tenant_admin','ROLE_system_admin')")
open class ScopeController(
    private val scopeAdminService: IScopeAdminService
) {

    @Operation(summary = "注册 scope", description = "在当前租户命名空间注册 scope；code 与平台预置/已有值冲突 → 400")
    @PostMapping
    @RequiresPermission(value = ["tenant:scope:create"])
    @Audited(
        type = AuditTypeEnum.DATA,
        action = AuditActionEnum.CREATE,
        module = "权限管理",
        description = "注册 scope #{request.code}",
        targetType = "Scope",
        riskLevel = RiskLevelEnum.MEDIUM,
        recordParams = false,
        recordBody = true
    )
    fun create(@RequestBody request: ScopeCreateReq): ScopeResp {
        return scopeAdminService.create(UserContext.requireTenantId(), request)
    }

    @Operation(
        summary = "Scope 列表",
        description = "分页查询当前租户可见 scope（含平台预置）。标准参数：q（命中 code/name）、filter（RSQL，selector：code/name/description/status/created_at/updated_at）、sort（默认 created_at desc, id desc）、page/size；" +
            "keyword/status 为兼容旧参数，与标准参数合并而非互斥"
    )
    @GetMapping
    fun page(
        @RequestParam(required = false) q: String?,
        @RequestParam(required = false) filter: String?,
        @RequestParam(required = false) sort: String?,
        @RequestParam(required = false) page: Long?,
        @RequestParam(defaultValue = "20") size: Long,
        @RequestParam(required = false) keyword: String?,
        @RequestParam(required = false) status: Int?
    ): PageResult<ScopeResp> {
        // legacy 单值参数并入标准 filter（合并不拒绝）
        val effectiveFilter = RsqlFilters.merge(
            filter,
            listOf(
                status?.let { "status==$it" }
            )
        )
        return scopeAdminService.page(
            tenantId = UserContext.requireTenantId(),
            q = q ?: keyword,
            filter = effectiveFilter,
            sort = sort,
            pageNum = PageRequests.clampPage(page),
            pageSize = PageRequests.clampSize(size)
        )
    }

    @Operation(summary = "Scope 详情")
    @GetMapping("/{uuid}")
    fun get(@PathVariable uuid: String): ScopeResp {
        return scopeAdminService.get(UserContext.requireTenantId(), uuid)
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "Scope not found: $uuid")
    }

    @Operation(summary = "更新 scope", description = "名称/描述（平台预置只读）")
    @PutMapping("/{uuid}")
    @RequiresPermission(value = ["tenant:scope:update"])
    @Audited(
        type = AuditTypeEnum.DATA,
        action = AuditActionEnum.UPDATE,
        module = "权限管理",
        description = "更新 scope",
        targetType = "Scope",
        targetId = "#uuid",
        riskLevel = RiskLevelEnum.MEDIUM,
        recordParams = false,
        recordBody = false
    )
    fun update(
        @PathVariable uuid: String,
        @RequestBody request: ScopeUpdateReq
    ): ScopeResp {
        return scopeAdminService.update(UserContext.requireTenantId(), uuid, request)
    }

    @Operation(summary = "停用 scope", description = "停用后应用注册/更新引用该 scope 被拒（存量应用不受影响）")
    @PostMapping("/{uuid}/deactivate")
    @RequiresPermission(value = ["tenant:scope:update"])
    @Audited(
        type = AuditTypeEnum.SECURITY,
        action = AuditActionEnum.DISABLE,
        module = "权限管理",
        description = "停用 scope",
        targetType = "Scope",
        targetId = "#uuid",
        riskLevel = RiskLevelEnum.HIGH,
        recordParams = false,
        recordBody = false
    )
    fun deactivate(@PathVariable uuid: String): ScopeResp {
        return scopeAdminService.deactivate(UserContext.requireTenantId(), uuid)
    }


    /**
     * 旧形态（弃用窗口）：停用 scope（PUT 形态）将在一个发布周期后移除（REST 标准：动作一律 POST）
     */
    @Deprecated("改用 POST /admv1/scopes/{uuid}/deactivate，本路径将在一个发布周期后移除")
    @Operation(summary = "停用 scope（旧路径，已弃用）")
    @PutMapping("/{uuid}/deactivate")
    @RequiresPermission(value = ["tenant:scope:update"])
    fun deactivateLegacy(@PathVariable uuid: String): ScopeResp {
        return deactivate(uuid)
    }

    @Operation(summary = "启用 scope")
    @PostMapping("/{uuid}/activate")
    @RequiresPermission(value = ["tenant:scope:update"])
    @Audited(
        type = AuditTypeEnum.DATA,
        action = AuditActionEnum.ENABLE,
        module = "权限管理",
        description = "启用 scope",
        targetType = "Scope",
        targetId = "#uuid",
        riskLevel = RiskLevelEnum.LOW,
        recordParams = false,
        recordBody = false
    )
    fun activate(@PathVariable uuid: String): ScopeResp {
        return scopeAdminService.activate(UserContext.requireTenantId(), uuid)
    }

    /**
     * 旧形态（弃用窗口）：启用 scope（PUT 形态）将在一个发布周期后移除（REST 标准：动作一律 POST）
     */
    @Deprecated("改用 POST /admv1/scopes/{uuid}/activate，本路径将在一个发布周期后移除")
    @Operation(summary = "启用 scope（旧路径，已弃用）")
    @PutMapping("/{uuid}/activate")
    @RequiresPermission(value = ["tenant:scope:update"])
    fun activateLegacy(@PathVariable uuid: String): ScopeResp {
        return activate(uuid)
    }
}
