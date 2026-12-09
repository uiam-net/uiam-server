package net.uiam.authn.controller

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import jakarta.servlet.http.HttpServletRequest
import jakarta.validation.Valid
import org.springframework.security.core.Authentication
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.http.HttpStatus
import org.springframework.web.bind.annotation.ResponseStatus
import org.springframework.web.bind.annotation.RestController
import net.uiam.authn.domain.req.QrLoginSessionCreateReq
import net.uiam.authn.domain.resp.QrLoginSessionResp
import net.uiam.authn.service.QrLoginSessionService
import net.uiam.authn.support.QrClientIpResolver
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError

/**
 * 扫码确认登录控制器（task-3，spec §6）
 *
 * 路由：
 * - POST /v1/authn/qr/sessions                 —— Web 端创建会话（公开 + IP 限流）
 * - GET  /v1/authn/qr/sessions/{qrToken}       —— Web 端轮询状态（公开 + IP 限流；CONFIRMED 一次性领取 token）
 * - POST /v1/authn/qr/sessions/{qrToken}/confirm —— 移动端扫码确认（需任意有效人类 JWT）
 * - POST /v1/authn/qr/sessions/{qrToken}/deny    —— 移动端扫码拒绝（需任意有效人类 JWT）
 *
 * confirm/deny 不在 permitAll 清单，落入 SecurityConfig 的 /v1 通配 authenticated 基线。
 *
 * 客户端 IP 一律经 [QrClientIpResolver] 可信代理感知解析（XFF 仅在 remoteAddr 命中
 * `uiam.authn.qr.trusted-proxies` 时采信），限流与审计同源。
 *
 * @author UIAM Team
 * @since 2026-09-07
 */
@Tag(name = "📱 扫码确认登录", description = "Web 生成二维码，移动端扫码确认，Web 轮询领取一次性登录 token")
@RestController
@RequestMapping("/v1/authn/qr")
class QrLoginController(
    private val qrLoginSessionService: QrLoginSessionService,
    private val clientIpResolver: QrClientIpResolver,
) {

    @Operation(summary = "创建扫码登录会话", description = "Web 端生成二维码前调用，返回 qrToken 与二维码内容")
    @ResponseStatus(HttpStatus.CREATED)
    @PostMapping("/sessions")
    fun createSession(
        @Valid @RequestBody(required = false) req: QrLoginSessionCreateReq?,
        httpRequest: HttpServletRequest,
    ): QrLoginSessionResp =
        qrLoginSessionService.create(req ?: QrLoginSessionCreateReq(), clientIpResolver.resolve(httpRequest))

    @Operation(summary = "轮询扫码状态", description = "CONFIRMED 时一次性返回登录 token，随后会话转 CONSUMED")
    @GetMapping("/sessions/{qrToken}")
    fun pollSession(
        @PathVariable qrToken: String,
        httpRequest: HttpServletRequest,
    ): QrLoginSessionResp =
        qrLoginSessionService.poll(qrToken, clientIpResolver.resolve(httpRequest))

    @Operation(summary = "扫码确认登录", description = "移动端确认（需人类 JWT）；创建时绑定租户则扫码账号必须同租户")
    @PostMapping("/sessions/{qrToken}/confirm")
    fun confirmSession(
        @PathVariable qrToken: String,
        authentication: Authentication,
        httpRequest: HttpServletRequest,
    ): QrLoginSessionResp =
        qrLoginSessionService.confirm(
            qrToken = qrToken,
            scannerJwt = requireJwt(authentication),
            clientIp = clientIpResolver.resolve(httpRequest),
            userAgent = httpRequest.getHeader("User-Agent"),
        )

    @Operation(summary = "扫码拒绝登录", description = "移动端拒绝（需人类 JWT），会话转 DENIED")
    @PostMapping("/sessions/{qrToken}/deny")
    fun denySession(
        @PathVariable qrToken: String,
        authentication: Authentication,
        httpRequest: HttpServletRequest,
    ): QrLoginSessionResp =
        qrLoginSessionService.deny(
            qrToken = qrToken,
            scannerJwt = requireJwt(authentication),
            clientIp = clientIpResolver.resolve(httpRequest),
            userAgent = httpRequest.getHeader("User-Agent"),
        )

    /** confirm/deny 仅接受 JWT 登录态（Personal API Key 等非 JWT 主体拒绝） */
    private fun requireJwt(authentication: Authentication): Jwt =
        (authentication as? JwtAuthenticationToken)?.token
            ?: throwError(ErrorCodeEnum.AUTHENTICATION_FAILED, "扫码确认需 JWT 登录态")
}
