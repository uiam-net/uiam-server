package net.uiam.protocol.oidc.web

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import org.springframework.http.HttpHeaders
import org.springframework.mock.web.MockFilterChain
import org.springframework.mock.web.MockHttpServletRequest
import org.springframework.mock.web.MockHttpServletResponse
import org.springframework.security.authentication.ProviderManager
import org.springframework.security.authentication.TestingAuthenticationToken
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.core.session.SessionRegistryImpl
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.core.OAuth2AccessToken
import org.springframework.security.oauth2.core.oidc.OidcIdToken
import org.springframework.security.oauth2.core.oidc.endpoint.OidcParameterNames
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository
import org.springframework.security.oauth2.server.authorization.oidc.authentication.OidcLogoutAuthenticationProvider
import org.springframework.security.oauth2.server.authorization.oidc.web.OidcLogoutEndpointFilter
import org.springframework.security.oauth2.server.authorization.oidc.web.authentication.OidcLogoutAuthenticationSuccessHandler
import net.uiam.authn.service.OidcLogoutTokenRevoker
import net.uiam.protocol.oidc.authentication.UiamOidcLogoutSuccessHandler
import java.security.Principal
import java.time.Instant

/**
 * 无状态 SPA 架构下的 `/oidc/logout` end_session 端点测试：
 * - 不创建、不依赖 `HttpSession`（零 `Set-Cookie`）；
 * - 带合法 `post_logout_redirect_uri` 时 `302` 回跳目标并附带 `state`，同时撤销 hint 对应令牌；
 * - 省略 `post_logout_redirect_uri` 时 `302` 回跳 `${uiam.portal.base-url}/login?logged_out=1`；
 * - 未注册 `post_logout_redirect_uri` 或未知 `id_token_hint` 返回 `400` 且不撤销令牌。
 */
class OidcLogoutEndpointFilterTest {

    private val registeredClientRepository = Mockito.mock(RegisteredClientRepository::class.java)
    private val authorizationService = Mockito.mock(OAuth2AuthorizationService::class.java)
    private val revoker = Mockito.mock(OidcLogoutTokenRevoker::class.java)
    private val registry = SessionRegistryImpl()

    private lateinit var filter: OidcLogoutEndpointFilter
    private lateinit var request: MockHttpServletRequest

    private val hint = "id-token-hint"
    private val portalFallbackUrl = "https://auth.uiam.net/login?logged_out=1"

    @BeforeEach
    fun setUp() {
        SecurityContextHolder.clearContext()
        Mockito.reset(registeredClientRepository, authorizationService, revoker)

        request = MockHttpServletRequest("GET", "/oidc/logout")
        filter = buildFilter(revokeEnabled = true)

        Mockito.`when`(registeredClientRepository.findByClientId(Mockito.anyString())).thenReturn(registeredClient())
        Mockito.`when`(registeredClientRepository.findById(Mockito.anyString())).thenReturn(registeredClient())
        Mockito.`when`(
            authorizationService.findByToken(hint, OAuth2TokenType(OidcParameterNames.ID_TOKEN))
        ).thenReturn(authorization())
    }

    @AfterEach
    fun tearDown() {
        SecurityContextHolder.clearContext()
    }

    private fun buildFilter(revokeEnabled: Boolean): OidcLogoutEndpointFilter {
        val provider = OidcLogoutAuthenticationProvider(
            registeredClientRepository, authorizationService, registry
        )
        return OidcLogoutEndpointFilter(ProviderManager(provider), "/oidc/logout").apply {
            setAuthenticationSuccessHandler(
                UiamOidcLogoutSuccessHandler(
                    delegate = OidcLogoutAuthenticationSuccessHandler(),
                    revoker = revoker,
                    authorizationService = authorizationService,
                    revokeEnabled = revokeEnabled,
                    fallbackRedirectUrl = portalFallbackUrl,
                )
            )
            setAuthenticationFailureHandler { _, response, _ -> response.sendError(400) }
        }
    }

    @Test
    fun `stateless logout with post_logout_redirect_uri redirects with state and revokes tokens`() {
        request.setQueryString(
            "id_token_hint=$hint&client_id=cli-1&" +
                "post_logout_redirect_uri=https://rp.example.com/post-logout&state=xyz"
        )
        request.addParameter("id_token_hint", hint)
        request.addParameter("client_id", "cli-1")
        request.addParameter("post_logout_redirect_uri", "https://rp.example.com/post-logout")
        request.addParameter("state", "xyz")
        val response = MockHttpServletResponse()

        filter.doFilter(request, response, MockFilterChain())

        assertEquals(302, response.status, "成功登出必须 302 回跳")
        assertEquals("https://rp.example.com/post-logout?state=xyz", response.redirectedUrl)
        assertNull(request.getSession(false), "无状态登出不得创建 HttpSession")
        assertTrue(response.getHeaders(HttpHeaders.SET_COOKIE).isEmpty(), "不得写出 Set-Cookie")
        Mockito.verify(revoker).revoke("access-token-value")
    }

    @Test
    fun `stateless logout without post_logout_redirect_uri redirects to portal login logged_out=1`() {
        request.setQueryString("id_token_hint=$hint&client_id=cli-1")
        request.addParameter("id_token_hint", hint)
        request.addParameter("client_id", "cli-1")
        val response = MockHttpServletResponse()

        filter.doFilter(request, response, MockFilterChain())

        assertEquals(302, response.status, "省略 post_logout_redirect_uri 时必须 302 回门户登录页")
        assertEquals(portalFallbackUrl, response.redirectedUrl)
        assertNull(request.getSession(false), "无状态登出不得创建 HttpSession")
        assertTrue(response.getHeaders(HttpHeaders.SET_COOKIE).isEmpty(), "不得写出 Set-Cookie")
        Mockito.verify(revoker).revoke("access-token-value")
    }

    @Test
    fun `unregistered post_logout_redirect_uri is rejected with 400`() {
        request.setQueryString(
            "id_token_hint=$hint&client_id=cli-1&post_logout_redirect_uri=https://evil.example.com/post-logout"
        )
        request.addParameter("id_token_hint", hint)
        request.addParameter("client_id", "cli-1")
        request.addParameter("post_logout_redirect_uri", "https://evil.example.com/post-logout")
        val response = MockHttpServletResponse()

        filter.doFilter(request, response, MockFilterChain())

        assertEquals(400, response.status, "未注册 redirect 必须拒绝（invalid_request）")
        assertNull(request.getSession(false))
        Mockito.verifyNoInteractions(revoker)
    }

    @Test
    fun `unknown id_token_hint is rejected with 400`() {
        request.setQueryString("id_token_hint=unknown-hint&client_id=cli-1")
        request.addParameter("id_token_hint", "unknown-hint")
        request.addParameter("client_id", "cli-1")
        val response = MockHttpServletResponse()

        filter.doFilter(request, response, MockFilterChain())

        assertEquals(400, response.status)
        Mockito.verifyNoInteractions(revoker)
    }

    @Test
    fun `revoke disabled redirects to fallback without revoking tokens`() {
        filter = buildFilter(revokeEnabled = false)
        request.setQueryString("id_token_hint=$hint")
        request.addParameter("id_token_hint", hint)
        val response = MockHttpServletResponse()

        filter.doFilter(request, response, MockFilterChain())

        assertEquals(302, response.status)
        assertEquals(portalFallbackUrl, response.redirectedUrl)
        Mockito.verifyNoInteractions(revoker)
    }

    private fun registeredClient(): RegisteredClient =
        RegisteredClient.withId("client-1")
            .clientId("cli-1")
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
            .redirectUri("https://rp.example.com/cb")
            .postLogoutRedirectUri("https://rp.example.com/post-logout")
            .scope("openid")
            .build()

    private fun authorization(): OAuth2Authorization {
        val idToken = OidcIdToken.withTokenValue(hint)
            .issuedAt(Instant.now().minusSeconds(60))
            .expiresAt(Instant.now().plusSeconds(3000))
            .claims {
                it["sub"] = "alice"
                it["aud"] = listOf("cli-1")
            }
            .build()
        val accessToken = OAuth2AccessToken(
            OAuth2AccessToken.TokenType.BEARER, "access-token-value", Instant.now(), Instant.now().plusSeconds(3600)
        )
        return OAuth2Authorization.withRegisteredClient(registeredClient())
            .id("authz-1")
            .principalName("0198c0de-0000-7000-8000-000000000001")
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
            .token(idToken)
            .accessToken(accessToken)
            .attribute(
                Principal::class.java.getName(),
                TestingAuthenticationToken("alice", "n/a", "ROLE_USER")
            )
            .build()
    }
}
