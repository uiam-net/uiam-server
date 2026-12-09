package net.uiam.protocol.oidc.controller

import io.swagger.v3.oas.annotations.tags.Tag
import jakarta.servlet.http.HttpServletRequest
import org.slf4j.LoggerFactory
import org.springframework.beans.factory.ObjectProvider
import org.springframework.http.HttpStatus
import org.springframework.http.MediaType
import org.springframework.http.ResponseEntity
import org.springframework.http.converter.HttpMessageNotReadableException
import org.springframework.web.bind.annotation.ExceptionHandler
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RestController
import net.uiam.audit.service.IAuditLogService
import net.uiam.authn.constant.BearerTokenRouterContract
import net.uiam.protocol.oidc.dcr.DcrAuditRecorder
import net.uiam.protocol.oidc.dcr.DcrMetadataException
import net.uiam.protocol.oidc.dcr.DcrRateLimiter
import net.uiam.protocol.oidc.dcr.DcrRegistrationService
import net.uiam.protocol.oidc.dcr.DcrClientRegistrationResp
import net.uiam.protocol.oidc.dcr.DcrRegistrationReq
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * RFC 7591 动态客户端注册端点（S091）
 *
 * `POST {issuer}/oidc/register`——与既有 `/oidc/` 端点族同路径风格（S091 原文的
 * `/connect/register` 仅为示意，以 discovery `registration_endpoint` 为准）。
 *
 * 安全模型（permitAll 放行到端点内完成认证，见 SecurityConfig）：
 * - `Authorization: Bearer rt-…`（RFC 7591 §3.3 初始访问令牌）→ IAT 门槛注册；
 * - 无凭证 → 受限开放注册（部署级开关，默认关；Codex 等 CLI 的 DCR 请求不带凭证）。
 *
 * 错误体走 RFC 7591 §3.2.2 形状，controller 局部 handler 处理，不落 unilibs 全局形状。
 *
 * @author UIAM Team
 * @since 2026-09-17
 */
@Tag(name = "🔗 全局 OIDC 协议", description = "RFC 7591 动态客户端注册端点")
@RestController
open class OidcDynamicRegistrationController(
    private val registrationService: DcrRegistrationService,
    private val rateLimiter: DcrRateLimiter,
    auditServiceProvider: ObjectProvider<IAuditLogService>
) {

    private val logger = LoggerFactory.getLogger(OidcDynamicRegistrationController::class.java)
    private val auditRecorder = DcrAuditRecorder(auditServiceProvider)

    @PostMapping("/oidc/register")
    fun register(
        request: HttpServletRequest,
        @RequestBody registrationRequest: DcrRegistrationReq
    ): ResponseEntity<DcrClientRegistrationResp> {
        val source = if (extractRegistrationToken(request) != null) "dynamic" else "dynamic-open"
        return try {
            rateLimiter.checkRegister(request)
            val presentedToken = extractRegistrationToken(request)
            val registered = registrationService.register(registrationRequest, presentedToken)
            auditRecorder.recordSuccess(registered.clientId, source, registered.clientName)
            ResponseEntity.ok().contentType(MediaType.APPLICATION_JSON).body(registered)
        } catch (failure: DcrMetadataException) {
            auditRecorder.recordFailure(source, failure.error, failure.message)
            throw failure
        } catch (failure: ProblemException) {
            auditRecorder.recordFailure(source, "invalid_token", failure.message)
            throw failure
        }
    }

    // ========== RFC 7591 §3.2.2 / §3.3.1 错误体 ==========

    @ExceptionHandler(DcrMetadataException::class)
    fun handleDcrMetadata(ex: DcrMetadataException): ResponseEntity<Map<String, String>> = rfcError(ex.status, ex.error, ex.message)

    /** 令牌服务（authn-biz）抛出的业务失败：一律按注册凭证无效 → 401 invalid_token */
    @ExceptionHandler(ProblemException::class)
    fun handleBusiness(ex: ProblemException): ResponseEntity<Map<String, String>> =
        rfcError(HttpStatus.UNAUTHORIZED, "invalid_token", ex.message)

    /** 请求体不是合法 JSON / 字段类型错：invalid_client_metadata（400） */
    @ExceptionHandler(HttpMessageNotReadableException::class)
    fun handleUnreadable(ex: HttpMessageNotReadableException): ResponseEntity<Map<String, String>> {
        logger.debug("DCR request body unreadable: {}", ex.message)
        return rfcError(HttpStatus.BAD_REQUEST, "invalid_client_metadata", "请求体不是合法的 client metadata JSON")
    }

    private fun rfcError(
        status: HttpStatus,
        error: String,
        description: String?
    ): ResponseEntity<Map<String, String>> = ResponseEntity
        .status(status)
        .contentType(MediaType.APPLICATION_JSON)
        .body(linkedMapOf("error" to error, "error_description" to (description ?: error)))

    /** 注册令牌提取：优先取路由过滤器标记的 rt- 原文，直连部署回退手工解析 Bearer 头 */
    private fun extractRegistrationToken(request: HttpServletRequest): String? {
        val tokenType = request.getAttribute(BearerTokenRouterContract.ATTR_TOKEN_TYPE) as? String
        if (tokenType == BearerTokenRouterContract.TOKEN_TYPE_REGISTRATION) {
            return request.getAttribute(BearerTokenRouterContract.ATTR_RAW_TOKEN) as? String
        }
        val header = request.getHeader("Authorization") ?: return null
        if (!header.startsWith("Bearer ")) return null
        val token = header.removePrefix("Bearer ").trim()
        // 只有 rt- 前缀视为注册令牌；其余 Bearer 形态不是本端点的凭证
        return token.takeIf { it.startsWith("rt-") }
    }
}
