package net.uiam.agent.outbound.controller

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import jakarta.servlet.http.HttpServletResponse
import jakarta.validation.Valid
import org.springframework.web.bind.annotation.DeleteMapping
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController
import net.uiam.agent.outbound.domain.req.OutboundAuthorizeReq
import net.uiam.agent.outbound.domain.req.OutboundOAuthCallbackReq
import net.uiam.agent.outbound.domain.req.OutboundOAuthStartReq
import net.uiam.agent.outbound.domain.resp.OutboundAuthorizeResp
import org.springframework.beans.factory.ObjectProvider
import net.uiam.agent.outbound.domain.resp.OutboundGrantResp
import net.uiam.agent.outbound.domain.resp.OutboundOAuthStartResp
import net.uiam.agent.outbound.domain.resp.OutboundProviderResp
import net.uiam.agent.outbound.repository.OutboundProviderRepository
import net.uiam.agent.outbound.service.OutboundAuthorizationService
import net.uiam.agent.outbound.service.OutboundProviderAdminService
import net.uiam.agent.outbound.service.OutboundTokenVaultService
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import java.net.URLEncoder
import java.nio.charset.StandardCharsets

@RestController
@Tag(name = "Agent Outbound Runtime & User Vault", description = "用户出站 3LO 授权管理与运行期统一出站决策端点")
class OutboundUserController(
    private val vaultService: OutboundTokenVaultService,
    private val authorizationService: OutboundAuthorizationService,
    private val providerRepositoryProvider: ObjectProvider<OutboundProviderRepository>? = null,
    private val providerAdminServiceProvider: ObjectProvider<OutboundProviderAdminService>? = null
) {

    @GetMapping("/v1/user/outbound-providers")
    @Operation(summary = "查询当前租户可供用户绑定的出站 3LO Provider 列表")
    fun listConnectableProviders(): Map<String, List<OutboundProviderResp>> {
        val tenantId = requireTenantId()
        val providerRepo = providerRepositoryProvider?.ifAvailable ?: return mapOf("data" to emptyList())
        val adminSvc = providerAdminServiceProvider?.ifAvailable ?: return mapOf("data" to emptyList())
        val items = providerRepo.listActiveByTenant(tenantId)
            .filter { it.providerType == "OAUTH2_AUTH_CODE" }
            .map(adminSvc::toProviderResp)
        return mapOf("data" to items)
    }

    @PostMapping("/v1/user/outbound-grants/{providerCode}/authorize")
    @Operation(summary = "发起用户出站 3LO 授权")
    fun startAuthorize(
        @PathVariable("providerCode") providerCode: String,
        @RequestBody(required = false) req: OutboundOAuthStartReq?
    ): OutboundOAuthStartResp {
        val tenantId = requireTenantId()
        val membershipId = requireMembershipId()
        return vaultService.startOAuthAuthorize(
            tenantId = tenantId,
            membershipId = membershipId,
            providerCode = providerCode,
            agentUuid = req?.agentUuid,
            requestedScopes = req?.scopes,
            redirectUri = req?.redirectUri
        )
    }

    @PostMapping("/v1/user/outbound-grants/callback")
    @Operation(summary = "SPA 提交出站 3LO 授权回调")
    fun completeCallbackFromSpa(@Valid @RequestBody req: OutboundOAuthCallbackReq): OutboundGrantResp {
        val membershipId = requireMembershipId()
        return vaultService.completeOAuthCallback(req.code, req.state, expectedMembershipId = membershipId).first
    }

    @GetMapping("/v1/outbound-oauth/callback")
    @Operation(summary = "浏览器出站 3LO OAuth 回调（permitAll，单次随机 state 消费）")
    fun browserCallback(
        @RequestParam("code") code: String,
        @RequestParam("state") state: String,
        response: HttpServletResponse
    ): Any? {
        val (grant, redirectUri) = vaultService.completeOAuthCallback(code, state)
        if (!redirectUri.isNullOrBlank()) {
            val sep = if (redirectUri.contains("?")) "&" else "?"
            val target = "$redirectUri${sep}status=success&grant_id=${urlEncode(grant.id ?: "")}&provider=${urlEncode(grant.providerCode ?: "")}"
            response.sendRedirect(target)
            return null
        }
        return grant
    }

    @GetMapping("/v1/user/outbound-grants")
    @Operation(summary = "查询当前用户已授权出站 Grant 列表")
    fun listUserGrants(): Map<String, List<OutboundGrantResp>> {
        val tenantId = requireTenantId()
        val membershipId = requireMembershipId()
        return mapOf("data" to vaultService.listUserGrants(tenantId, membershipId))
    }

    @DeleteMapping("/v1/user/outbound-grants/{id}")
    @Operation(summary = "撤销当前用户出站 Grant")
    fun revokeUserGrant(@PathVariable("id") id: String): Map<String, Boolean> {
        val tenantId = requireTenantId()
        val membershipId = requireMembershipId()
        vaultService.revokeUserGrant(tenantId, membershipId, id)
        return mapOf("revoked" to true)
    }

    @PostMapping("/v1/agents/outbound/authorize")
    @Operation(summary = "运行期统一出站决策与 Broker 受控取票")
    fun authorizeOutbound(@Valid @RequestBody req: OutboundAuthorizeReq): OutboundAuthorizeResp =
        authorizationService.authorize(req)

    private fun requireTenantId(): Long =
        RequestContext.getTenantId() ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "无法获取当前租户ID")

    private fun requireMembershipId(): Long =
        RequestContext.getUserId() ?: throwError(ErrorCodeEnum.AUTHENTICATION_FAILED, "未认证")

    private fun urlEncode(value: String): String = URLEncoder.encode(value, StandardCharsets.UTF_8)
}
