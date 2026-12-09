package net.uiam.authn.controller

import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.rest.pagination.toPageAll
import net.uiam.authn.domain.req.DisplayNameUpdateCommand
import net.uiam.authn.domain.req.WebAuthnAssertionOptionsReq
import net.uiam.authn.domain.req.WebAuthnAttestationOptionsReq
import net.uiam.authn.domain.req.WebAuthnLoginReq
import net.uiam.authn.domain.req.WebAuthnRegistrationReq
import net.uiam.authn.domain.resp.WebAuthnCredentialResp
import net.uiam.authn.domain.resp.WebAuthnLoginResp
import net.uiam.authn.domain.resp.WebAuthnRegistrationResp
import net.uiam.authn.flow.store.FlowSessionStore
import net.uiam.authn.service.IWebAuthnService
import net.uiam.authn.support.PasskeyRateLimiter
import net.uiam.core.context.RequestContext
import net.uiam.core.context.runWithoutTenantFilter
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.resp.SpaceResp
import net.uiam.core.exception.throwError
import net.uiam.core.service.user.ISpaceService
import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.Parameter
import io.swagger.v3.oas.annotations.tags.Tag
import jakarta.servlet.http.HttpServletRequest
import org.springframework.web.bind.annotation.*
import jakarta.validation.Valid
import net.uiam.audit.annotation.AuditIgnore

/**
 * WebAuthn/Passkey 认证 Controller
 *
 * 提供 Passkey 注册、登录和管理 API
 *
 * 匿名面（终审 F-3）：assertion options 在托管登录页下 permitAll 且每次调用落一条
 * 挑战行——经 [PasskeyRateLimiter] 按 IP 限流（默认 10/min，超限 429），封顶灌表与
 * allowCredentials 用户枚举探测面。
 *
 * @author UIAM Team
 * @since 2026-02-06
 */
@Tag(name = "🔐 Passkey 认证", description = "WebAuthn/Passkey 认证 API")
@RestController
@RequestMapping("/v1/authn/passkey")
class WebAuthnController(
    private val webAuthnService: IWebAuthnService,
    private val passkeyRateLimiter: PasskeyRateLimiter,
    private val spaceService: ISpaceService? = null,
    private val flowSessionStore: FlowSessionStore? = null,
) {

    companion object {
        private const val HEADER_SPACE_ID = "X-Space-Id"
    }

    /**
     * 获取注册选项（Attestation Options）
     *
     * POST /v1/authn/passkey/attestation/options
     */
    @PostMapping("/attestation/options")
    @Operation(summary = "获取 Passkey 注册选项", description = "生成注册挑战，返回给客户端进行 Passkey 注册")
    @AuditIgnore
    fun attestationOptions(@Valid @RequestBody request: WebAuthnAttestationOptionsReq): WebAuthnRegistrationResp {
        val userId = requireCurrentMembershipId()
        val tenantId = requireCurrentTenantInternalId()

        return webAuthnService.startRegistration(
            tenantId = tenantId,
            userId = userId,
            displayName = request.displayName?.ifBlank { "Passkey" } ?: "Passkey"
        )
    }

    /**
     * 完成注册（Attestation Result）
     *
     * POST /v1/authn/passkey/attestation/result
     */
    @PostMapping("/attestation/result")
    @Operation(summary = "完成 Passkey 注册", description = "验证客户端注册响应，保存 Passkey 凭证")
    fun attestationResult(
        @Valid @RequestBody request: WebAuthnRegistrationReq,
        httpRequest: HttpServletRequest
    ): Boolean {
        return withResolvedSpace(httpRequest, requireSameTenantIfAuthenticated = true) { resolvedTenantId ->
            webAuthnService.finishRegistration(
                request = request,
                tenantId = resolvedTenantId ?: requireCurrentTenantInternalId(),
                userId = requireCurrentMembershipId(),
                requestHost = httpRequest.serverName,
                requestOrigin = httpRequest.getHeader("Origin"),
            )
        }
    }

    /**
     * 获取认证选项（Assertion Options）
     *
     * POST /v1/authn/passkey/assertion/options
     */
    @PostMapping("/assertion/options")
    @Operation(summary = "获取 Passkey 认证选项", description = "生成登录挑战，返回给客户端进行 Passkey 认证")
    @AuditIgnore
    fun assertionOptions(
        @Valid @RequestBody request: WebAuthnAssertionOptionsReq,
        httpRequest: HttpServletRequest
    ): WebAuthnLoginResp {
        // 匿名端点限流（终审 F-3）：挑战行每次落库，先按 IP 封顶再发挑战
        passkeyRateLimiter.checkAssertionOptions(httpRequest)

        return withResolvedSpace(httpRequest, bodySpaceId = request.spaceId) { resolvedTenantId ->
            val tenantId = resolvedTenantId ?: requireCurrentTenantInternalId()
            val rawOrigin = httpRequest.getHeader("Origin")

            if (rawOrigin != null) {
                webAuthnService.startLogin(
                    tenantId = tenantId,
                    userIdentifier = request.userIdentifier,
                    requestHost = httpRequest.serverName,
                    requestOrigin = rawOrigin,
                )
            } else {
                webAuthnService.startLogin(
                    tenantId = tenantId,
                    userIdentifier = request.userIdentifier,
                    requestHost = httpRequest.serverName,
                )
            }
        }
    }

    /**
     * 完成认证（Assertion Result）
     *
     * POST /v1/authn/passkey/assertion/result
     */
    @PostMapping("/assertion/result")
    @Operation(summary = "完成 Passkey 认证", description = "验证客户端认证响应，返回认证结果和用户信息")
    fun assertionResult(
        @Valid @RequestBody request: WebAuthnLoginReq,
        httpRequest: HttpServletRequest
    ): WebAuthnLoginResp {
        return withResolvedSpace(
            httpRequest = httpRequest,
            bodySpaceId = request.spaceId,
            flowToken = request.flowToken,
        ) { _ ->
            webAuthnService.finishLogin(
                request = request,
                requestHost = httpRequest.serverName,
                requestOrigin = httpRequest.getHeader("Origin"),
            )
        }
    }

    /**
     * 获取用户的 Passkey 列表
     *
     * GET /v1/authn/passkey/credentials
     */
    @GetMapping("/credentials")
    @Operation(summary = "获取 Passkey 列表", description = "获取当前用户的所有 Passkey 凭证")
    fun listCredentials(): PageResult<WebAuthnCredentialResp> {
        return (webAuthnService.getUserCredentials(requireCurrentMembershipId())).toPageAll()
    }

    /**
     * 删除 Passkey
     *
     * DELETE /v1/authn/passkey/credentials/{credentialId}
     */
    @DeleteMapping("/credentials/{credentialId}")
    @Operation(summary = "删除 Passkey", description = "删除指定的 Passkey 凭证")
    fun deleteCredential(
        @Parameter(description = "凭证ID") @PathVariable credentialId: String
    ): Boolean {
        return webAuthnService.deleteCredential(requireCurrentMembershipId(), credentialId)
    }

    /**
     * 更新 Passkey 显示名称
     *
     * PUT /v1/authn/passkey/credentials/{credentialId}
     */
    @PutMapping("/credentials/{credentialId}")
    @Operation(summary = "更新 Passkey 名称", description = "更新 Passkey 的显示名称（设备名称）")
    fun updateDisplayName(
        @Parameter(description = "凭证ID") @PathVariable credentialId: String,
        query: DisplayNameUpdateCommand
    ): Boolean {
        return webAuthnService.updateDisplayName(requireCurrentMembershipId(), credentialId, query.displayName)
    }

    private fun <T> withResolvedSpace(
        httpRequest: HttpServletRequest,
        bodySpaceId: String? = null,
        flowToken: String? = null,
        requireSameTenantIfAuthenticated: Boolean = false,
        block: (resolvedTenantId: Long?) -> T,
    ): T {
        val headerSpaceUuid = httpRequest.getHeader(HEADER_SPACE_ID)?.trim()?.takeIf { it.isNotEmpty() }
        val bodySpaceUuid = bodySpaceId?.trim()?.takeIf { it.isNotEmpty() }
        if (headerSpaceUuid != null && bodySpaceUuid != null && headerSpaceUuid != bodySpaceUuid) {
            throwError(ErrorCodeEnum.INVALID_PARAMETER, "X-Space-Id 请求头与请求体 space_id 不一致")
        }
        val explicitSpaceUuid = headerSpaceUuid ?: bodySpaceUuid
        val resolvedSpace: SpaceResp? = when {
            explicitSpaceUuid != null && spaceService != null ->
                runWithoutTenantFilter { spaceService.getByUuid(explicitSpaceUuid) }
                    ?: throwError(ErrorCodeEnum.SPACE_NOT_FOUND, "空间不存在: %s", explicitSpaceUuid)

            explicitSpaceUuid == null && !flowToken.isNullOrBlank() && flowSessionStore != null && spaceService != null -> {
                val flowState = flowSessionStore.load(flowToken.trim())
                when {
                    flowState == null -> null
                    !flowState.spaceUuid.isNullOrBlank() ->
                        runWithoutTenantFilter { spaceService.getByUuid(flowState.spaceUuid) }
                    flowState.spaceInternalId != null ->
                        runWithoutTenantFilter { spaceService.getById(flowState.spaceInternalId) }
                    else -> null
                }
            }

            else -> null
        }

        if (resolvedSpace == null) {
            return block(RequestContext.getTenantId())
        }

        val spaceInternalId = resolvedSpace.internalId
            ?: throwError(ErrorCodeEnum.SPACE_NOT_FOUND, "空间内部ID缺失: %s", resolvedSpace.id)
        val spaceTenantId = resolvedSpace.internalTenantId
            ?: throwError(ErrorCodeEnum.SPACE_NOT_FOUND, "空间归属租户缺失: %s", resolvedSpace.id)

        if (requireSameTenantIfAuthenticated) {
            val currentTenantId = RequestContext.getTenantId()
            if (currentTenantId != null && currentTenantId != spaceTenantId) {
                throwError(ErrorCodeEnum.ACCESS_DENIED, "空间所属租户与当前租户不符")
            }
        }

        val snapshot = RequestContext.getSnapshot()
        return try {
            RequestContext.setTenantId(spaceTenantId)
            RequestContext.setSpace(
                spaceId = spaceInternalId,
                spaceTier = resolvedSpace.tier,
                spaceCode = resolvedSpace.code,
            )
            block(spaceTenantId)
        } finally {
            RequestContext.restoreFrom(snapshot)
        }
    }

    private fun requireCurrentMembershipId(): Long = RequestContext.requireUserId()

    private fun requireCurrentTenantInternalId(): Long = RequestContext.requireTenantId()
}
