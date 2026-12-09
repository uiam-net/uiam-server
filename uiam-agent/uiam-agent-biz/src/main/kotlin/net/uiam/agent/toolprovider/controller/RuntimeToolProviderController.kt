package net.uiam.agent.toolprovider.controller

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import jakarta.validation.Valid
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.PutMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RestController
import net.uiam.agent.toolprovider.ToolProviderCallerGuard
import net.uiam.agent.toolprovider.ToolProviderRuntimeService
import net.uiam.agent.toolprovider.domain.req.OrgMembersResolveReq
import net.uiam.agent.toolprovider.domain.req.ToolProviderManifestReq
import net.uiam.agent.toolprovider.domain.resp.OrgMembersResolveResp
import net.uiam.agent.toolprovider.domain.resp.ToolProviderDiscoverResp
import net.uiam.agent.toolprovider.domain.resp.ToolProviderManifestSyncResp
import net.uiam.audit.annotation.Audited
import net.uiam.audit.domain.enums.AuditActionEnum
import net.uiam.audit.domain.enums.AuditTypeEnum
import net.uiam.audit.domain.enums.RiskLevelEnum

/**
 * 工具提供方运行面 Controller（UTIS v1 Task 6，`/v1/tool-providers` 路径）。
 *
 * 调用方是提供方自身的 PEP M2M 凭证（非租户用户），豁免于
 * `TenantResolverFilter` 的 EXCLUDE_PATHS；租户语义一律从**已验签 JWT** 的
 * `tenant_id` claim 恢复（[ToolProviderCallerGuard.requireTenantId]），每个
 * 方法第一行 [ToolProviderCallerGuard.requirePolicy] fail-closed 解析
 * `tool_pep_policy` 并校验能力开关，绝不信任客户端可自报的请求头。
 *
 * 审计（Review Focus 5）：清单申报体不含凭据类字段，但按最小泄漏面原则
 * `recordBody = false`——审计只落动作/路径/主体，不落请求体与授权头。
 *
 * @author UIAM Team
 */
@Tag(name = "工具提供方运行面", description = "UTIS v1 提供方 PEP 专用（清单同步等，M2M 凭证调用）")
@RestController
@RequestMapping("/v1/tool-providers")
open class RuntimeToolProviderController(
    private val callerGuard: ToolProviderCallerGuard,
    private val runtimeService: ToolProviderRuntimeService,
) {

    @Operation(
        summary = "同步工具清单",
        description = "提供方 PEP 凭证调用；幂等 upsert 工具与权限码，manifest_hash 键序无关",
    )
    @PutMapping("/{providerCode}/manifest")
    @Audited(
        type = AuditTypeEnum.DATA,
        action = AuditActionEnum.UPDATE,
        module = "工具提供方",
        riskLevel = RiskLevelEnum.MEDIUM,
        recordBody = false,
    )
    open fun syncManifest(
        @PathVariable("providerCode") providerCode: String,
        @Valid @RequestBody req: ToolProviderManifestReq,
    ): ToolProviderManifestSyncResp {
        val jwt = (SecurityContextHolder.getContext().authentication as? JwtAuthenticationToken)?.token
        val policy = callerGuard.requirePolicy(jwt, { it.allowManifestSync })
        val tenantId = callerGuard.requireTenantId(jwt)
        return runtimeService.syncManifest(tenantId, policy, providerCode, req)
    }

    /**
     * 发现目录（spec §4.4：供当前租户的 外部编排器 / Codex / 员工查询已启用的受治理
     * 工具提供方）。与 syncManifest 不同，不要求 `tool_pep_policy`——租户语义
     * 仍一律从已验签 JWT 恢复（无租户 claim 的凭证 fail-closed 403）。
     * 返回体即 `ToolProviderDiscoverResp`（`{ data: [...] }`）信封本身，无第二层包装。
     */
    @Operation(
        summary = "发现工具提供方目录",
        description = "当前租户已启用提供方摘要（code/display_name/provider_type/resource_indicator/mcp_endpoint/rest_base_url/tool_count），不含策略与凭据字段",
    )
    @GetMapping("/discover")
    @Audited(
        type = AuditTypeEnum.DATA,
        action = AuditActionEnum.READ,
        module = "工具提供方",
        riskLevel = RiskLevelEnum.LOW,
        recordBody = false,
    )
    open fun discover(): ToolProviderDiscoverResp {
        val jwt = (SecurityContextHolder.getContext().authentication as? JwtAuthenticationToken)?.token
        val tenantId = callerGuard.requireTenantId(jwt)
        return runtimeService.discover(tenantId)
    }

    /**
     * 组织 → 活跃成员解析（数据范围展开用；仅允许 `tool_pep_policy.enabled == true`
     * 的 M2M 调用方）。跨租户 org uuid 一律无结果（租户谓词钉在 org 查询本身，
     * 见 [net.uiam.agent.toolprovider.OrgMemberResolveQuery]）。
     */
    @Operation(
        summary = "解析组织活跃成员",
        description = "org_uuids（1..200）→ 当前租户活跃成员 identity/membership uuid 去重并集；未知/跨租户 org uuid 静默跳过",
    )
    @PostMapping("/org-members/resolve")
    @Audited(
        type = AuditTypeEnum.DATA,
        action = AuditActionEnum.READ,
        module = "工具提供方",
        riskLevel = RiskLevelEnum.LOW,
        recordBody = false,
    )
    open fun resolveOrgMembers(
        @Valid @RequestBody req: OrgMembersResolveReq,
    ): OrgMembersResolveResp {
        val jwt = (SecurityContextHolder.getContext().authentication as? JwtAuthenticationToken)?.token
        val policy = callerGuard.requirePolicy(jwt)
        val tenantId = callerGuard.requireTenantId(jwt)
        return runtimeService.resolveOrgMembers(tenantId, policy, req)
    }
}
