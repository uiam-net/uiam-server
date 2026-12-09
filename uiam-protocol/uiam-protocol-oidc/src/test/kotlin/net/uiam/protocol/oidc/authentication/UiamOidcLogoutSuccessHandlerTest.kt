package net.uiam.protocol.oidc.authentication

import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import org.springframework.security.core.Authentication
import org.springframework.security.oauth2.core.oidc.endpoint.OidcParameterNames
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType
import org.springframework.security.oauth2.server.authorization.oidc.authentication.OidcLogoutAuthenticationToken
import org.springframework.security.web.authentication.AuthenticationSuccessHandler
import net.uiam.authn.service.OidcLogoutTokenRevoker

/**
 * 006：end_session 成功后的撤销联动——delegate（会话失效+回跳）先执行，
 * 再按 hint 反查授权记录撤销 access/refresh；开关关闭或无 hint 时零撤销。
 */
class UiamOidcLogoutSuccessHandlerTest {

    private val delegate = Mockito.mock(AuthenticationSuccessHandler::class.java)
    private val revoker = Mockito.mock(OidcLogoutTokenRevoker::class.java)
    private val authorizationService = Mockito.mock(OAuth2AuthorizationService::class.java)
    private val request = Mockito.mock(HttpServletRequest::class.java)
    private val response = Mockito.mock(HttpServletResponse::class.java)

    private fun logoutToken(hint: String): Authentication =
        OidcLogoutAuthenticationToken(
            hint,
            org.springframework.security.authentication.TestingAuthenticationToken("u-42", "n/a"),
            "session-1",
            "cli-1",
            null,
            null
        )

    private fun authorizationWithAccessToken(): OAuth2Authorization {
        val accessToken = org.springframework.security.oauth2.core.OAuth2AccessToken(
            org.springframework.security.oauth2.core.OAuth2AccessToken.TokenType.BEARER,
            "access-token-value",
            java.time.Instant.now(),
            java.time.Instant.now().plusSeconds(3600)
        )
        return OAuth2Authorization.withRegisteredClient(
            org.springframework.security.oauth2.server.authorization.client.RegisteredClient
                .withId("c1").clientId("cli-1")
                .authorizationGrantType(org.springframework.security.oauth2.core.AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri("https://rp.example.com/cb")
                .build()
        )
            .id("authz-1")
            .principalName("u-42")
            .authorizationGrantType(org.springframework.security.oauth2.core.AuthorizationGrantType.AUTHORIZATION_CODE)
            .accessToken(accessToken)
            .build()
    }

    @Test
    fun `delegate runs first then revoker revokes access token by hint`() {
        val hint = "id-token-hint-value"
        Mockito.`when`(
            authorizationService.findByToken(hint, OAuth2TokenType(OidcParameterNames.ID_TOKEN))
        ).thenReturn(authorizationWithAccessToken())

        val handler = UiamOidcLogoutSuccessHandler(
            delegate, revoker, authorizationService, revokeEnabled = true
        )
        handler.onAuthenticationSuccess(request, response, logoutToken(hint))

        val inOrder = Mockito.inOrder(delegate, revoker)
        inOrder.verify(delegate).onAuthenticationSuccess(request, response, logoutToken(hint))
        inOrder.verify(revoker).revoke("access-token-value")
    }

    @Test
    fun `revoke disabled skips revoker but delegate still runs`() {
        val handler = UiamOidcLogoutSuccessHandler(
            delegate, revoker, authorizationService, revokeEnabled = false
        )
        handler.onAuthenticationSuccess(request, response, logoutToken("hint"))

        Mockito.verify(delegate).onAuthenticationSuccess(request, response, logoutToken("hint"))
        Mockito.verifyNoInteractions(revoker)
    }

    @Test
    fun `no hint or unknown authorization skips revoke silently`() {
        val handler = UiamOidcLogoutSuccessHandler(
            delegate, revoker, authorizationService, revokeEnabled = true
        )
        Mockito.`when`(
            authorizationService.findByToken("hint", OAuth2TokenType(OidcParameterNames.ID_TOKEN))
        ).thenReturn(null)

        handler.onAuthenticationSuccess(request, response, logoutToken("hint"))

        Mockito.verifyNoInteractions(revoker)
    }

    @Test
    fun `omitted post_logout_redirect_uri uses fallbackRedirectUrl and revokes token`() {
        val hint = "id-token-hint-value"
        Mockito.`when`(
            authorizationService.findByToken(hint, OAuth2TokenType(OidcParameterNames.ID_TOKEN))
        ).thenReturn(authorizationWithAccessToken())

        val mockReq = org.springframework.mock.web.MockHttpServletRequest("GET", "/oidc/logout")
        val mockResp = org.springframework.mock.web.MockHttpServletResponse()
        val handler = UiamOidcLogoutSuccessHandler(
            delegate,
            revoker,
            authorizationService,
            revokeEnabled = true,
            fallbackRedirectUrl = "https://auth.uiam.net/login?logged_out=1",
        )

        handler.onAuthenticationSuccess(mockReq, mockResp, logoutToken(hint))

        org.junit.jupiter.api.Assertions.assertEquals(302, mockResp.status)
        org.junit.jupiter.api.Assertions.assertEquals("https://auth.uiam.net/login?logged_out=1", mockResp.redirectedUrl)
        org.junit.jupiter.api.Assertions.assertNull(mockReq.getSession(false))
        Mockito.verifyNoInteractions(delegate)
        Mockito.verify(revoker).revoke("access-token-value")
    }

    @Test
    fun `present post_logout_redirect_uri delegates even when fallbackRedirectUrl is configured`() {
        val hint = "id-token-hint-value"
        val tokenWithRedirect = OidcLogoutAuthenticationToken(
            hint,
            org.springframework.security.authentication.TestingAuthenticationToken("u-42", "n/a"),
            null,
            "cli-1",
            "https://rp.example.com/post-logout",
            "st-1"
        )
        val handler = UiamOidcLogoutSuccessHandler(
            delegate,
            revoker,
            authorizationService,
            revokeEnabled = true,
            fallbackRedirectUrl = "https://auth.uiam.net/login?logged_out=1",
        )

        handler.onAuthenticationSuccess(request, response, tokenWithRedirect)

        Mockito.verify(delegate).onAuthenticationSuccess(request, response, tokenWithRedirect)
    }
}
