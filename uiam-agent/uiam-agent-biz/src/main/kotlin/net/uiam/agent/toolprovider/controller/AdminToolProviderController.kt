package net.uiam.agent.toolprovider.controller

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import jakarta.validation.Valid
import org.springframework.http.HttpStatus
import org.springframework.web.bind.annotation.DeleteMapping
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.PutMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.ResponseStatus
import org.springframework.web.bind.annotation.RestController
import net.uiam.agent.toolprovider.ToolProviderAdminService
import net.uiam.agent.toolprovider.domain.req.ToolProviderCreateReq
import net.uiam.agent.toolprovider.domain.req.ToolProviderUpdateReq
import net.uiam.agent.toolprovider.domain.resp.ToolProviderResp
import net.uiam.agent.toolprovider.domain.resp.ToolProviderRotateSecretResp
import net.uiam.agent.toolprovider.domain.resp.ToolProviderToolResp
import net.uiam.audit.annotation.Audited
import net.uiam.audit.domain.enums.AuditActionEnum
import net.uiam.audit.domain.enums.AuditTypeEnum
import net.uiam.audit.domain.enums.RiskLevelEnum
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.core.context.RequestContext
import tech.zhenbei.unilibs.jooq.extension.PageRequests
import tech.zhenbei.unilibs.rest.pagination.PageResult

/**
 * 工具提供方管理 Controller（UTIS v1，企业租户 /admv1）。
 *
 * 一次性凭据泄漏面（Review Focus 5）：明文 clientSecret 只出现在
 * [create] 与 [rotateSecret] 的当次响应；两个端点的 `@Audited` 均为
 * `recordBody = false`（且 create 请求体本就不含 secret），审计切面
 * （`AuditLogAspect`）从不落响应体——凭据不进任何审计列；其余读取端点
 * 由服务层保证 `pepCredentials = null`。
 *
 * @author UIAM Team
 */
@Tag(name = "工具提供方管理", description = "UTIS v1 工具提供方接入（CRUD + PEP M2M 应用供给/轮换）")
@RestController
@RequestMapping("/admv1/tool-providers")
open class AdminToolProviderController(
    private val toolProviderAdminService: ToolProviderAdminService,
) {

    @Operation(summary = "查询工具提供方列表（分页）", description = "标准参数：q/provider_type/page/size/sort")
    @GetMapping
    @RequiresPermission(value = ["tenant:tool_provider:list"])
    open fun list(
        @RequestParam(required = false) q: String?,
        @RequestParam(required = false, name = "provider_type") providerType: String?,
        @RequestParam(required = false) sort: String?,
        @RequestParam(required = false) page: Long?,
        @RequestParam(required = false) size: Long?,
    ): PageResult<ToolProviderResp> {
        return toolProviderAdminService.page(
            RequestContext.requireTenantId(),
            q = q,
            providerType = providerType,
            pageNum = PageRequests.clampPage(page),
            pageSize = PageRequests.clampSize(size),
            sort = sort,
        )
    }

    @Operation(summary = "查询工具提供方详情")
    @GetMapping("/{uuid}")
    @RequiresPermission(value = ["tenant:tool_provider:list"])
    open fun get(@PathVariable("uuid") uuid: String): ToolProviderResp {
        return toolProviderAdminService.get(RequestContext.requireTenantId(), uuid)
    }

    @Operation(summary = "分页查询工具提供方名下的托管工具", description = "标准参数：q/category/sync_status/page/size")
    @GetMapping("/{uuid}/tools")
    @RequiresPermission(value = ["tenant:tool_provider:list"])
    open fun listTools(
        @PathVariable("uuid") uuid: String,
        @RequestParam(required = false) q: String?,
        @RequestParam(required = false) category: String?,
        @RequestParam(required = false, name = "sync_status") syncStatus: String?,
        @RequestParam(required = false) page: Long?,
        @RequestParam(required = false) size: Long?,
    ): PageResult<ToolProviderToolResp> {
        return toolProviderAdminService.pageTools(
            tenantId = RequestContext.requireTenantId(),
            providerUuid = uuid,
            q = q,
            category = category,
            syncStatus = syncStatus,
            pageNum = PageRequests.clampPage(page),
            pageSize = PageRequests.clampSize(size),
        )
    }

    @Operation(
        summary = "创建工具提供方",
        description = "createPepApplication=true（默认）时供给 PEP 专用 M2M 应用；明文凭据仅本次响应返回",
    )
    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    @RequiresPermission(value = ["tenant:tool_provider:create"])
    open fun create(@Valid @RequestBody req: ToolProviderCreateReq): ToolProviderResp {
        return toolProviderAdminService.create(RequestContext.requireTenantId(), req)
    }

    @Operation(summary = "更新工具提供方", description = "code/providerType/resourceIndicator 创建后不可改")
    @PutMapping("/{uuid}")
    @RequiresPermission(value = ["tenant:tool_provider:update"])
    open fun update(
        @PathVariable("uuid") uuid: String,
        @Valid @RequestBody req: ToolProviderUpdateReq,
    ): ToolProviderResp {
        return toolProviderAdminService.update(RequestContext.requireTenantId(), uuid, req)
    }

    @Operation(summary = "删除工具提供方", description = "停用绑定的 PEP M2M 应用并软删提供方行")
    @DeleteMapping("/{uuid}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @RequiresPermission(value = ["tenant:tool_provider:delete"])
    @Audited(
        type = AuditTypeEnum.DATA,
        action = AuditActionEnum.DELETE,
        module = "工具提供方",
        riskLevel = RiskLevelEnum.HIGH,
        recordBody = false,
    )
    open fun delete(@PathVariable("uuid") uuid: String) {
        toolProviderAdminService.delete(RequestContext.requireTenantId(), uuid)
    }

    @Operation(summary = "轮换 PEP M2M 密钥", description = "双密钥重叠轮换，新明文仅本次返回")
    @PostMapping("/{uuid}/rotate-secret")
    @RequiresPermission(value = ["tenant:tool_provider:rotate_secret"])
    @Audited(
        type = AuditTypeEnum.SECURITY,
        action = AuditActionEnum.SECRET_ROTATE,
        module = "工具提供方",
        riskLevel = RiskLevelEnum.HIGH,
        recordBody = false,
    )
    open fun rotateSecret(@PathVariable("uuid") uuid: String): ToolProviderRotateSecretResp {
        return toolProviderAdminService.rotateSecret(RequestContext.requireTenantId(), uuid)
    }
}
