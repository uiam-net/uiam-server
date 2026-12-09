package net.uiam.protocol.oidc.authentication

import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.slf4j.LoggerFactory
import org.springframework.security.core.Authentication
import org.springframework.security.oauth2.core.oidc.endpoint.OidcParameterNames
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType
import org.springframework.security.oauth2.server.authorization.oidc.authentication.OidcLogoutAuthenticationToken
import org.springframework.security.web.DefaultRedirectStrategy
import org.springframework.security.web.RedirectStrategy
import org.springframework.security.web.authentication.AuthenticationSuccessHandler
import org.springframework.security.web.authentication.logout.SecurityContextLogoutHandler
import net.uiam.authn.service.OidcLogoutTokenRevoker

/**
 * 006：end_session 成功处理器（无状态 SPA 适配）。
 *
 * - 当请求携带已校验的 `post_logout_redirect_uri` 时，委托 SAS 默认 handler 清理并 `302` 回跳；
 * - 当省略 `post_logout_redirect_uri` 且配置了 [fallbackRedirectUrl] 时，清理当前上下文并 `302`
 *   跳回 `${uiam.portal.base-url}/login?logged_out=1`（绝不写 Cookie、不建 HttpSession）；
 * - 随后按 `id_token_hint` 反查授权记录撤销 access/refresh（开关：revokeEnabled）。
 * 撤销失败不阻断登出。
 */
class UiamOidcLogoutSuccessHandler(
    private val delegate: AuthenticationSuccessHandler,
    private val revoker: OidcLogoutTokenRevoker,
    private val authorizationService: OAuth2AuthorizationService,
    private val revokeEnabled: Boolean,
    private val fallbackRedirectUrl: String? = null,
) : AuthenticationSuccessHandler by delegate {

    private val logger = LoggerFactory.getLogger(UiamOidcLogoutSuccessHandler::class.java)
    private val redirectStrategy: RedirectStrategy = DefaultRedirectStrategy()

    override fun onAuthenticationSuccess(
        request: HttpServletRequest,
        response: HttpServletResponse,
        authentication: Authentication
    ) {
        val logoutToken = authentication as? OidcLogoutAuthenticationToken
        val hasPostLogoutRedirect = logoutToken?.postLogoutRedirectUri?.isNotBlank() == true
        if (!hasPostLogoutRedirect && !fallbackRedirectUrl.isNullOrBlank()) {
            if (logoutToken?.isPrincipalAuthenticated == true) {
                SecurityContextLogoutHandler().apply { isInvalidateHttpSession = false }
                    .logout(request, response, logoutToken.principal as? Authentication)
            }
            redirectStrategy.sendRedirect(request, response, fallbackRedirectUrl)
        } else {
            delegate.onAuthenticationSuccess(request, response, authentication)
        }
        if (!revokeEnabled) return
        runCatching { revokeByHint(authentication) }
            .onFailure { logger.warn("skip token revocation on oidc logout: {}", it.message) }
    }

    private fun revokeByHint(authentication: Authentication) {
        val token = authentication as? OidcLogoutAuthenticationToken ?: return
        val hint = token.idTokenHint ?: return
        val authorization = authorizationService.findByToken(
            hint,
            OAuth2TokenType(OidcParameterNames.ID_TOKEN)
        ) ?: return
        val accessTokenValue = authorization.accessToken?.token?.tokenValue ?: return
        revoker.revoke(accessTokenValue)
    }
}
