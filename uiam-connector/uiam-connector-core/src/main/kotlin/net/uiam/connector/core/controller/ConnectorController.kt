package net.uiam.connector.core.controller

import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.rest.pagination.toPageAll
import net.uiam.authn.service.IFlowBackfillService
import net.uiam.authn.service.blocksLegacyLoginToken
import net.uiam.connector.core.api.ConnectorType
import net.uiam.connector.core.domain.req.ConnectorCallbackReq
import net.uiam.connector.core.domain.req.ConnectorLoginReq
import net.uiam.connector.core.domain.resp.ConnectorListItem
import net.uiam.connector.core.domain.resp.SocialIdentityItemResp
import net.uiam.connector.core.domain.resp.SocialLoginResp
import net.uiam.connector.core.service.ConnectorConfigService
import net.uiam.connector.core.service.SocialIdentityService
import net.uiam.connector.core.service.SocialLoginOutcome
import net.uiam.connector.core.service.SocialLoginService
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.util.SecurityUtils
import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import jakarta.validation.Valid
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.validation.annotation.Validated
import org.springframework.web.bind.annotation.*

/**
 * 社交登录连接器 API
 *
 * 提供社交登录、绑定/解绑等面向终端用户的接口。
 *
 * @author UIAM Team
 * @since 2026-04-09
 */
@Tag(name = "Connectors", description = "社交登录连接器")
@RestController
@RequestMapping("/v1/connectors")
@Validated
open class ConnectorController {

    @Autowired
    lateinit var configService: ConnectorConfigService

    @Autowired
    lateinit var loginService: SocialLoginService

    @Autowired
    lateinit var identityService: SocialIdentityService

    @Autowired
    lateinit var spaceRepository: net.uiam.core.repository.SpaceRepository

    @Autowired
    lateinit var identityRepository: net.uiam.core.repository.IdentityRepository

    @Autowired
    lateinit var tenantRepository: net.uiam.core.repository.TenantRepository

    // 跨模块可选装配约定（同 ConnectorRedirectCallbackController.bridgeTicketService）：
    // 回填实现 FlowBackfillService 在 authn-biz，仅整机装配时在场
    @Autowired(required = false)
    var flowBackfill: net.uiam.authn.service.IFlowBackfillService? = null

    // ================================ uuid 解析 ================================

    private fun requireSpaceInternalId(uuid: String): Long =
        spaceRepository.findSpaceByUuid(uuid)?.id
            ?: throwError(ErrorCodeEnum.SPACE_NOT_FOUND, "空间不存在: $uuid")

    private fun requireUserIdentityInternalId(uuid: String): Long =
        identityRepository.findIdentityByUuid(uuid)?.id
            ?: throwError(ErrorCodeEnum.IDENTITY_NOT_FOUND, "用户不存在: $uuid")

    /**
     * 自助绑定 / 解绑 / 列举只允许操作本人的身份：请求参数 `user_id` 须与登录 JWT 的
     * `identity_uuid` claim 一致。先校验归属、再解析存在性——他人的 uuid 无论是否真实存在对外同为 403，
     * 也不消耗一次性的 OAuth state。
     */
    private fun requireOwnedIdentityInternalId(userId: String): Long {
        val callerIdentityUuid = SecurityUtils.getClaim(CLAIM_IDENTITY_UUID) as? String
        if (callerIdentityUuid.isNullOrBlank()) {
            throwError(ErrorCodeEnum.ACCESS_DENIED, "当前登录凭证未关联身份，无法管理社交绑定")
        }
        if (callerIdentityUuid != userId) {
            throwError(ErrorCodeEnum.ACCESS_DENIED, "只能管理本人的社交绑定")
        }
        return requireUserIdentityInternalId(userId)
    }

    @Operation(summary = "获取已启用的 connector 列表")
    @GetMapping
    open fun listConnectors(
        @RequestParam("space_id", required = false) spaceId: String?,
        @RequestParam("type", required = false) type: String?
    ): PageResult<ConnectorListItem> {
        // space_id（uuid）显式参数 > RequestContext（已登录场景）> 报错
        val effectiveSpaceId = spaceId?.let(::requireSpaceInternalId)
            ?: net.uiam.core.context.RequestContext.getSpaceId()
            ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "space_id 不能为空（也未在登录上下文中找到）")
        // 若提供 type，校验是否在 ConnectorType 支持范围内（不支持就 400，给调用方明确反馈）
        if (!type.isNullOrBlank()) {
            ConnectorType.fromCode(type.trim())
                ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "不支持的 connector 类型: $type")
        }
        return (configService.listEnabled(effectiveSpaceId, type).map { entity ->
            val t = ConnectorType.fromCode(entity.connectorType!!)
            ConnectorListItem(
                type = entity.connectorType!!,
                displayName = t?.displayName ?: entity.name ?: entity.connectorType ?: "",
                icon = t?.icon ?: "default",
                enabled = true,
            )
        }).toPageAll()
    }

    @Operation(summary = "获取社交登录授权 URL")
    @GetMapping("/{type}/auth-url")
    open fun getAuthUrl(
        @PathVariable("type") type: String,
        @RequestParam("space_id") spaceId: String,
        @RequestParam("redirect_uri") redirectUri: String,
    ): Map<String, Any> {
        val info = loginService.getAuthorizationInfo(requireSpaceInternalId(spaceId), type, redirectUri)
        val result = mutableMapOf<String, Any>(
            "authUrl" to info.authUrl,
            "state" to info.state,
            "mode" to info.mode.name.lowercase(),
        )
        if (info.sdkUrl != null) result["sdkUrl"] = info.sdkUrl
        if (info.params.isNotEmpty()) result["params"] = info.params
        return result
    }

    @Operation(summary = "OAuth 回调处理（P1-3：租户内存在身份时附带 token）")
    @PostMapping("/{type}/callback")
    open fun callback(
        @PathVariable("type") type: String,
        @RequestParam("space_id") spaceId: String,
        @Valid @RequestBody req: ConnectorCallbackReq,
    ): SocialLoginResp {
        val result = loginService.handleCallback(requireSpaceInternalId(spaceId), type, req.code, req.redirectUri, req.state)
        val resp = toSocialLoginResp(result)

        // task-14（spec §6.3）：带 flow_token 时在 provider 验证成功、membership 内部 id
        // 在手处回填主因子证据（策略补 MFA 落点）。宽松口径（FlowBackfillService）：
        // flow 会话过期 → 无 flow 继续；FLOW_STAGE_INVALID 等照常传播（用户需看到拒绝）。
        // flow_token 为空 → 原路径零变化。
        // H1/M1（修复轮 1）：回填后处于 PENDING（需补 MFA）/ DENIED（策略拒绝）→
        // 旧字段登录 token 置空（服务端硬强制；页面按"旧字段空 + flow"切 MFA/拒绝面板）。
        val flowToken = req.flowToken?.takeIf { it.isNotBlank() } ?: return resp
        val membershipInternalId = result.membership?.id ?: return resp
        val flowResp = flowBackfill?.recordPrimaryFactorLenient(flowToken, membershipInternalId, membershipInternalId)
        val attached = flowResp?.copy(result = null)
        return if (flowResp?.blocksLegacyLoginToken() == true) {
            resp.copy(token = null, flow = attached)
        } else {
            resp.copy(flow = attached)
        }
    }

    @Operation(summary = "code2session 登录（小程序；P1-1）")
    @PostMapping("/{type}/login")
    open fun codeLogin(
        @PathVariable("type") type: String,
        @Valid @RequestBody req: ConnectorLoginReq,
    ): SocialLoginResp {
        val spaceInternalId = resolveLoginSpaceId(req)
        return toSocialLoginResp(loginService.handleCodeLogin(spaceInternalId, type, req.jsCode))
    }

    private fun toSocialLoginResp(result: SocialLoginOutcome): SocialLoginResp = SocialLoginResp(
        userId = result.identity.uuid ?: "",
        token = result.token,
        openid = result.socialUser.providerUserId,
        unionId = result.socialUser.unionId,
    )

    /** spaceId(uuid) > tenantCode > scene(视作 tenantCode)；租户路径落默认空间 */
    private fun resolveLoginSpaceId(req: ConnectorLoginReq): Long {
        req.spaceId?.takeIf { it.isNotBlank() }?.let { return requireSpaceInternalId(it) }
        val code = req.tenantCode?.takeIf { it.isNotBlank() }
            ?: req.scene?.takeIf { it.isNotBlank() }
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "spaceId / tenantCode / scene 至少提供一个")
        val tenant = tenantRepository.findTenantByCode(code.trim())
            ?: throwError(ErrorCodeEnum.TENANT_NOT_FOUND, "租户不存在: $code")
        val space = spaceRepository.findSpaceByCode(tenant.id!!, DEFAULT_SPACE_CODE)
            ?: throwError(ErrorCodeEnum.SPACE_NOT_FOUND, "租户默认空间不存在: $code")
        return space.id!!
    }

    @Operation(summary = "绑定社交账号（仅本人）", description = "把第三方账号绑到当前登录用户自己的身份上；user_id 须等于登录 JWT 的身份")
    @PostMapping("/{type}/bind")
    open fun bind(
        @PathVariable("type") type: String,
        @RequestParam("space_id") spaceId: String,
        @RequestParam("user_id") userId: String,
        @Valid @RequestBody req: ConnectorCallbackReq,
    ): Map<String, Any> {
        // 归属校验先于一切查找：他人的 uuid 在解析空间 / 身份之前即被拒绝
        val identityId = requireOwnedIdentityInternalId(userId)
        val identity = loginService.handleBind(
            requireSpaceInternalId(spaceId), identityId,
            type, req.code, req.redirectUri, req.state
        )
        return mapOf(
            "bound" to true,
            "connectorType" to type,
            "nickname" to (identity.nickname ?: ""),
        )
    }

    @Operation(summary = "解绑社交账号（仅本人）")
    @DeleteMapping("/{type}/bind")
    open fun unbind(
        @PathVariable("type") type: String,
        @RequestParam("user_id") userId: String,
    ): Map<String, Any> {
        identityService.unbind(requireOwnedIdentityInternalId(userId), type)
        return mapOf("unbound" to true)
    }

    @Operation(summary = "获取当前用户的社交身份列表（仅本人）")
    @GetMapping("/identities")
    open fun listIdentities(@RequestParam("user_id") userId: String): PageResult<SocialIdentityItemResp> {
        return identityService.listByUserId(requireOwnedIdentityInternalId(userId)).map { entity ->
            SocialIdentityItemResp(
                connectorType = entity.connectorType,
                providerUserId = entity.providerUserId,
                nickname = entity.nickname,
                avatar = entity.avatar,
                createdAt = entity.createdAt?.toString(),
            )
        }.toPageAll()
    }

    companion object {
        private const val DEFAULT_SPACE_CODE = "default"

        /** 人类登录签发的 JWT 均携带的身份锚点（uuid-only 契约） */
        private const val CLAIM_IDENTITY_UUID = "identity_uuid"
    }
}
