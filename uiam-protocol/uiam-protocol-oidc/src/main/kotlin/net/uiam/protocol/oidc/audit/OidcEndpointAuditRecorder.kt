package net.uiam.protocol.oidc.audit

import org.slf4j.LoggerFactory
import org.springframework.beans.factory.ObjectProvider
import org.springframework.security.core.Authentication
import org.springframework.security.oauth2.server.authorization.oidc.authentication.OidcLogoutAuthenticationToken
import org.springframework.security.web.authentication.AuthenticationFailureHandler
import org.springframework.security.web.authentication.AuthenticationSuccessHandler
import net.uiam.audit.domain.entity.AuditLogEntity
import net.uiam.audit.domain.enums.AuditActionEnum
import net.uiam.audit.domain.enums.AuditTypeEnum
import net.uiam.audit.service.IAuditLogService
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse

/**
 * 006：/oidc/logout、/oidc/revoke 的 filter 型端点审计。
 *
 * filter 端点走不了 @Audited 注解（无 controller 方法切点），经
 * [IAuditLogService.saveAsync] 落同一张审计表；无审计装配的环境（协议模块独立
 * 测试/裁剪部署）静默降级为 debug 日志。
 */
class OidcEndpointAuditRecorder(
    private val auditServiceProvider: ObjectProvider<IAuditLogService>
) {
    private val logger = LoggerFactory.getLogger(OidcEndpointAuditRecorder::class.java)

    fun recordLogout(principalName: String?, clientId: String?, success: Boolean) =
        record(AuditActionEnum.LOGOUT, "OIDC end_session 登出（clientId=$clientId, success=$success）", principalName)

    fun recordTokenRevocation(principalName: String?, clientId: String?, success: Boolean) =
        record(AuditActionEnum.TOKEN_REVOKE, "OIDC token 撤销（clientId=$clientId, success=$success）", principalName)

    private fun record(action: AuditActionEnum, description: String, principalName: String?) {
        val auditService = auditServiceProvider.getIfAvailable()
        if (auditService == null) {
            logger.debug("audit service unavailable, skip oidc endpoint audit: {}", description)
            return
        }
        runCatching {
            auditService.saveAsync(
                AuditLogEntity(
                    auditType = AuditTypeEnum.SECURITY.code,
                    action = action.code,
                    module = MODULE,
                    description = description,
                    username = principalName
                )
            )
        }.onFailure { logger.warn("oidc endpoint audit failed: {}", it.message) }
    }

    companion object {
        private const val MODULE = "OAuth2 协议端点"

        /** 从 end_session 认证结果提取 principal/client 标识。 */
        fun actors(authentication: Authentication?): Pair<String?, String?> {
            val token = authentication as? OidcLogoutAuthenticationToken
            val principalName = token?.principal?.let { p ->
                (p as? org.springframework.security.core.Authentication)?.name ?: p.toString()
            }
            return principalName to token?.clientId
        }
    }
}

/**
 * end_session 成功路径的审计包装：先记审计再委托默认回跳（审计失败不阻断登出）。
 */
class AuditingLogoutSuccessHandler(
    private val delegate: AuthenticationSuccessHandler,
    private val recorder: OidcEndpointAuditRecorder
) : AuthenticationSuccessHandler by delegate {

    override fun onAuthenticationSuccess(
        request: HttpServletRequest,
        response: HttpServletResponse,
        authentication: Authentication
    ) {
        val (principalName, clientId) = OidcEndpointAuditRecorder.actors(authentication)
        recorder.recordLogout(principalName, clientId, success = true)
        delegate.onAuthenticationSuccess(request, response, authentication)
    }
}

/**
 * end_session 失败路径（400 invalid_request/invalid_token）的审计包装。
 */
class AuditingLogoutFailureHandler(
    private val delegate: AuthenticationFailureHandler,
    private val recorder: OidcEndpointAuditRecorder
) : AuthenticationFailureHandler by delegate {

    override fun onAuthenticationFailure(
        request: HttpServletRequest,
        response: HttpServletResponse,
        exception: org.springframework.security.core.AuthenticationException
    ) {
        recorder.recordLogout(principalName = null, clientId = null, success = false)
        delegate.onAuthenticationFailure(request, response, exception)
    }
}

/**
 * /oidc/revoke 成功路径（RFC 7009，黑名单联动见 UiamOAuth2AuthorizationService 036）。
 */
class AuditingRevocationSuccessHandler(
    private val delegate: AuthenticationSuccessHandler,
    private val recorder: OidcEndpointAuditRecorder
) : AuthenticationSuccessHandler by delegate {

    override fun onAuthenticationSuccess(
        request: HttpServletRequest,
        response: HttpServletResponse,
        authentication: Authentication
    ) {
        val clientId = (authentication.details as? Map<*, *>)?.get("client_id")?.toString()
        recorder.recordTokenRevocation(authentication.name, clientId, success = true)
        delegate.onAuthenticationSuccess(request, response, authentication)
    }
}
