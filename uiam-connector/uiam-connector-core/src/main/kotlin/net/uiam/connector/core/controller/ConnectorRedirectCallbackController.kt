package net.uiam.connector.core.controller

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import org.slf4j.LoggerFactory
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.beans.factory.annotation.Value
import org.springframework.http.HttpStatus
import org.springframework.http.ResponseEntity
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController
import net.uiam.authn.service.IBridgeTicketService
import net.uiam.connector.core.service.SocialLoginService
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import java.net.URI

/**
 * 社交登录 REDIRECT 回调端点（task-6，spec §3.1；S1 静态回调）
 *
 * 整页跳转型社交登录：provider 302 回本端点（浏览器 top-level 跳转，非前端 fetch），
 * 服务端优先经 [SocialLoginService.handleCallbackByState] 从 Redis `oauth:state:{state}`
 * 恢复 `spaceId` / `redirectUri` / `flowToken`（也兼容显式 `space_id` 参数直调），
 * 成功后把 JWT 换成 60s 一次性 bridgeToken，302 回门户登录页 `${uiam.portal.base-url}/login?bridge={bridgeToken}`；
 * 门户页再调 `POST /v1/authn/bridge/consume` 换回 token 建立会话。
 *
 * 安全边界：
 * - state 校验完全复用既有 callback 链路（Redis 一次性，防 CSRF/重放），不绕过；
 * - 302 目标固定为配置化的门户 `/login?...`（bridgeToken 为 SecureRandom hex，
 *   无注入面）——防开放重定向；
 * - 失败（state 无效/身份未绑定/无 membership/票据服务未装配/任何业务异常）统一
 *   302 `${uiam.portal.base-url}/login?error=social_callback_failed`，原因只记服务端日志，不泄露给 URL；
 * - 公开性由 SecurityConfig 基线 /v1/connectors/ 通配放行覆盖（登录页无 JWT）。
 *
 * @author UIAM Team
 * @since 2026-09-07
 */
@Tag(name = "Connectors", description = "社交登录连接器")
@RestController
@RequestMapping("/v1/connectors")
open class ConnectorRedirectCallbackController {

    private val logger = LoggerFactory.getLogger(ConnectorRedirectCallbackController::class.java)

    @Autowired
    lateinit var loginService: SocialLoginService

    @Autowired
    lateinit var spaceRepository: net.uiam.core.repository.SpaceRepository

    // 跨模块可选装配约定（同 SocialTokenService.tokenService）：uiam-authn-biz 仅整机装配时在场
    @Autowired(required = false)
    var bridgeTicketService: IBridgeTicketService? = null

    // task-14：主因子回填服务（FlowBackfillService 在 authn-biz，可选装配）
    @Autowired(required = false)
    var flowBackfill: net.uiam.authn.service.IFlowBackfillService? = null

    @Value("\${uiam.portal.base-url:http://localhost:3003}")
    var portalBaseUrl: String = ""

    @Operation(summary = "社交登录 REDIRECT 回调", description = "整页跳转型社交登录回跳：完成登录并 302 回门户登录页")
    @GetMapping("/{type}/redirect-callback")
    open fun redirectCallback(
        @PathVariable("type") type: String,
        @RequestParam("space_id", required = false) spaceId: String? = null,
        @RequestParam("code", required = false) code: String?,
        @RequestParam("state") state: String,
        // Google 等 OIDC provider 的 token exchange 要求回传与授权请求一致的 redirect_uri；
        // S1 下由 Redis oauth:state:{state} 恢复，查询参数仅作旧链路兜底
        @RequestParam("redirect_uri", required = false) redirectUri: String? = null,
        // task-14：旧链路透传的 flow 会话令牌；S1 下优先从 Redis state 元数据恢复
        @RequestParam("flow_token", required = false) flowToken: String? = null,
    ): ResponseEntity<Void> {
        val base = portalBaseUrl.trimEnd('/')
        val target = try {
            val (outcome, stateFlowToken) = if (!spaceId.isNullOrBlank()) {
                val spaceInternalId = spaceRepository.findSpaceByUuid(spaceId)?.id
                    ?: throwError(ErrorCodeEnum.SPACE_NOT_FOUND, "空间不存在: %s", spaceId)
                loginService.handleCallback(spaceInternalId, type, code ?: "", redirectUri ?: "", state) to null
            } else {
                loginService.handleCallbackByState(state, type, code ?: "", null)
            }

            val token = outcome.token
                ?: throwError(ErrorCodeEnum.OPERATION_NOT_ALLOWED, "该账号在此租户无成员关系，无法登录")

            val issuer = bridgeTicketService
                ?: throwError(ErrorCodeEnum.OPERATION_NOT_ALLOWED, "Bridge 票据服务未装配")

            // task-14（spec §6.3）：provider 验证成功、membership 内部 id 在手处回填主因子
            // 证据（策略补 MFA 落点）。宽松口径：flow 会话过期 → null → 无 flow 继续；
            // FLOW_STAGE_INVALID 等传播进下方 catch → 既有 error 302（用户需看到拒绝）。
            // continuation 的 result 剥离——登录 token 由票据 consume 一次性下发。
            val requestedFlowToken = flowToken?.takeIf { it.isNotBlank() } ?: stateFlowToken?.takeIf { it.isNotBlank() }
            val flowResp = requestedFlowToken?.let { ft ->
                outcome.membership?.id?.let { membershipId ->
                    flowBackfill?.recordPrimaryFactorLenient(ft, membershipId, membershipId)?.copy(result = null)
                }
            }

            val bridgeToken = if (flowResp != null) issuer.issueWithFlow(token, flowResp) else issuer.issue(token)
            buildString {
                append(base).append("/login?bridge=").append(bridgeToken)
                if (requestedFlowToken != null) {
                    // 裁决：302 回 /login 时追加 &flow_token=（门户 consume 时回传）
                    append("&flow_token=").append(java.net.URLEncoder.encode(requestedFlowToken, Charsets.UTF_8))
                }
            }
        } catch (e: Exception) {
            // 失败原因只落服务端日志；回跳 URL 统一 error 语义，不泄露细节
            logger.warn("Social redirect callback failed: type={}, spaceId={}, reason={}", type, spaceId, e.message)
            "$base$ERROR_REDIRECT_TARGET"
        }
        return ResponseEntity.status(HttpStatus.FOUND).location(URI.create(target)).build()
    }

    companion object {
        /** 失败统一回跳目标（门户登录页按此展示社交登录失败提示） */
        const val ERROR_REDIRECT_TARGET = "/login?error=social_callback_failed"
    }
}
