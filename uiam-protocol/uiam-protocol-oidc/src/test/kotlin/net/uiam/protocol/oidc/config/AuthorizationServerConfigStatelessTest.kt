package net.uiam.protocol.oidc.config

import com.nimbusds.jose.jwk.JWKSet
import jakarta.servlet.Filter
import org.jooq.DSLContext
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import org.springframework.context.annotation.AnnotationConfigApplicationContext
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.context.annotation.Primary
import org.springframework.http.HttpHeaders
import org.springframework.mock.env.MockEnvironment
import org.springframework.mock.web.MockFilterChain
import org.springframework.mock.web.MockHttpServletRequest
import org.springframework.mock.web.MockHttpServletResponse
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder
import org.springframework.security.crypto.password.PasswordEncoder
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.core.OAuth2AccessToken
import org.springframework.security.oauth2.core.oidc.OidcIdToken
import org.springframework.security.oauth2.core.oidc.endpoint.OidcParameterNames
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings
import org.springframework.security.web.SecurityFilterChain
import org.springframework.security.web.csrf.CsrfFilter
import org.springframework.security.web.savedrequest.RequestCacheAwareFilter
import net.uiam.authn.service.ICredentialBaseService
import net.uiam.authn.service.ILoginAttemptTracker
import net.uiam.authn.service.ITokenExchangeService
import net.uiam.authn.service.OidcLogoutTokenRevoker
import net.uiam.core.service.security.TenantStatusGuard
import net.uiam.core.service.system.ITenantService
import net.uiam.protocol.oidc.authentication.TenantAwareProviderCustomizer
import net.uiam.protocol.oidc.repository.ApplicationSecretReader
import net.uiam.protocol.oidc.service.IActiveTokenService
import tools.jackson.databind.json.JsonMapper
import java.security.Principal
import java.time.Instant

/**
 * 真实 [AuthorizationServerConfig] 过滤链无状态 / 零 Cookie / 网关顺序测试：
 * - `securityMatcher` 严格限定于 `/oidc` 与 `/.well-known` 前缀（`/login`、`/consent`、`/qr-confirm.html` 不再命中）；
 * - 强制 `SessionCreationPolicy.STATELESS`、`requestCache.disable()`、`csrf.disable()`；
 * - `/oidc/authorize` 优先命中 `OidcAuthorizeGatewayFilter`（先于 SAS 验证过滤器）并零 Cookie 跳转至门户 `/authorize`；
 * - `/oidc/device_verify` 返回 `501 not_implemented` `problem+json`；
 * - `/oidc/logout` 省略 `post_logout_redirect_uri` 时 `302` 回跳 `${uiam.portal.base-url}/login?logged_out=1`。
 */
class AuthorizationServerConfigStatelessTest {

    private lateinit var context: AnnotationConfigApplicationContext
    private lateinit var filterChainProxy: Filter
    private lateinit var asFilterChain: SecurityFilterChain
    private lateinit var registeredClientRepository: RegisteredClientRepository
    private lateinit var authorizationService: OAuth2AuthorizationService
    private lateinit var logoutRevoker: OidcLogoutTokenRevoker

    private val objectMapper = JsonMapper.builder().build()

    @BeforeEach
    fun setUp() {
        context = AnnotationConfigApplicationContext().apply {
            environment = MockEnvironment().withProperty("uiam.portal.base-url", "https://auth.uiam.net")
            register(TestConfig::class.java, AuthorizationServerConfig::class.java)
            refresh()
        }
        filterChainProxy = context.getBean("springSecurityFilterChain", Filter::class.java)
        asFilterChain = context.getBean("authorizationServerSecurityFilterChain", SecurityFilterChain::class.java)
        registeredClientRepository = context.getBean(RegisteredClientRepository::class.java)
        authorizationService = context.getBean(OAuth2AuthorizationService::class.java)
        logoutRevoker = context.getBean(OidcLogoutTokenRevoker::class.java)
    }

    @AfterEach
    fun tearDown() {
        context.close()
        SecurityContextHolder.clearContext()
    }

    @Test
    fun `securityMatcher covers only oidc and well-known paths and disables requestCache and csrf`() {
        assertTrue(asFilterChain.matches(MockHttpServletRequest("GET", "/oidc/authorize")))
        assertTrue(asFilterChain.matches(MockHttpServletRequest("POST", "/oidc/token")))
        assertTrue(asFilterChain.matches(MockHttpServletRequest("POST", "/oidc/register")))
        assertTrue(asFilterChain.matches(MockHttpServletRequest("GET", "/oidc/device_verify")))
        assertTrue(asFilterChain.matches(MockHttpServletRequest("GET", "/.well-known/openid-configuration")))
        assertTrue(asFilterChain.matches(MockHttpServletRequest("GET", "/.well-known/oauth-protected-resource")))

        assertFalse(asFilterChain.matches(MockHttpServletRequest("GET", "/login")))
        assertFalse(asFilterChain.matches(MockHttpServletRequest("GET", "/login/options")))
        assertFalse(asFilterChain.matches(MockHttpServletRequest("POST", "/login/session")))
        assertFalse(asFilterChain.matches(MockHttpServletRequest("GET", "/consent")))
        assertFalse(asFilterChain.matches(MockHttpServletRequest("GET", "/qr-confirm.html")))
        assertFalse(asFilterChain.matches(MockHttpServletRequest("GET", "/v1/users")))

        assertFalse(asFilterChain.filters.any { it is RequestCacheAwareFilter })
        assertFalse(asFilterChain.filters.any { it is CsrfFilter })
    }

    @Test
    fun `authorize GET and form POST pass through OidcAuthorizeGatewayFilter before SAS and create no session`() {
        val client = RegisteredClient.withId("app-1")
            .clientId("spa-client")
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
            .redirectUri("https://rp.example.com/cb")
            .scope("openid")
            .clientSettings(ClientSettings.builder().requireProofKey(true).build())
            .build()
        Mockito.`when`(registeredClientRepository.findByClientId("spa-client")).thenReturn(client)

        val getReq = MockHttpServletRequest("GET", "/oidc/authorize").apply {
            addParameter("response_type", "code")
            addParameter("client_id", "spa-client")
            addParameter("redirect_uri", "https://rp.example.com/cb")
            addParameter("scope", "openid")
            addParameter("state", "s-1")
            addParameter("code_challenge", "ch-1")
            addParameter("code_challenge_method", "S256")
        }
        val getResp = MockHttpServletResponse()
        filterChainProxy.doFilter(getReq, getResp, MockFilterChain())

        assertEquals(302, getResp.status)
        assertTrue(getResp.getHeader(HttpHeaders.LOCATION)!!.startsWith("https://auth.uiam.net/authorize?"))
        assertEquals("no-store", getResp.getHeader(HttpHeaders.CACHE_CONTROL))
        assertEquals("no-cache", getResp.getHeader(HttpHeaders.PRAGMA))
        assertNull(getReq.getSession(false))
        assertTrue(getResp.getHeaders(HttpHeaders.SET_COOKIE).isEmpty())

        val badReq = MockHttpServletRequest("GET", "/oidc/authorize").apply {
            addParameter("client_id", "unknown-client")
        }
        val badResp = MockHttpServletResponse()
        filterChainProxy.doFilter(badReq, badResp, MockFilterChain())

        assertEquals(400, badResp.status)
        assertNull(badResp.getHeader(HttpHeaders.LOCATION))
        assertEquals("invalid_parameter", objectMapper.readTree(badResp.contentAsString).get("code").asText())
        assertNull(badReq.getSession(false))
    }

    @Test
    fun `device_verify returns 501 not_implemented problem+json without HTML login redirect`() {
        val req = MockHttpServletRequest("GET", "/oidc/device_verify").apply {
            addHeader(HttpHeaders.ACCEPT, "text/html")
        }
        val resp = MockHttpServletResponse()

        filterChainProxy.doFilter(req, resp, MockFilterChain())

        assertEquals(501, resp.status)
        assertNull(resp.getHeader(HttpHeaders.LOCATION))
        assertTrue(resp.contentType?.contains("application/problem+json") == true)
        assertEquals("not_implemented", objectMapper.readTree(resp.contentAsString).get("code").asText())
        assertNull(req.getSession(false))
        assertTrue(resp.getHeaders(HttpHeaders.SET_COOKIE).isEmpty())
    }

    @Test
    fun `logout without post_logout_redirect_uri redirects to portal login logged_out=1 without cookies`() {
        val client = RegisteredClient.withId("app-1")
            .clientId("spa-client")
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
            .redirectUri("https://rp.example.com/cb")
            .scope("openid")
            .build()
        val idToken = OidcIdToken.withTokenValue("hint-1")
            .issuedAt(Instant.now().minusSeconds(30))
            .expiresAt(Instant.now().plusSeconds(300))
            .claims {
                it["sub"] = "alice"
                it["aud"] = listOf("spa-client")
            }
            .build()
        val authz = OAuth2Authorization.withRegisteredClient(client)
            .id("authz-1")
            .principalName("0198c0de-0000-7000-8000-000000000001")
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
            .token(idToken)
            .accessToken(
                OAuth2AccessToken(
                    OAuth2AccessToken.TokenType.BEARER,
                    "access-tok-1",
                    Instant.now(),
                    Instant.now().plusSeconds(300),
                )
            )
            .attribute(Principal::class.java.getName(), org.springframework.security.authentication.TestingAuthenticationToken("alice", "n/a"))
            .build()

        Mockito.`when`(registeredClientRepository.findById("app-1")).thenReturn(client)
        Mockito.`when`(authorizationService.findByToken("hint-1", OAuth2TokenType(OidcParameterNames.ID_TOKEN))).thenReturn(authz)

        val req = MockHttpServletRequest("GET", "/oidc/logout").apply {
            setQueryString("id_token_hint=hint-1")
            addParameter("id_token_hint", "hint-1")
        }
        val resp = MockHttpServletResponse()

        filterChainProxy.doFilter(req, resp, MockFilterChain())

        assertEquals(302, resp.status)
        assertEquals("https://auth.uiam.net/login?logged_out=1", resp.redirectedUrl)
        assertNull(req.getSession(false))
        assertTrue(resp.getHeaders(HttpHeaders.SET_COOKIE).isEmpty())
        Mockito.verify(logoutRevoker).revoke("access-tok-1")
    }

    @Configuration
    @EnableWebSecurity
    open class TestConfig {

        @Bean
        open fun oauth2Properties(): OAuth2Properties = OAuth2Properties(issuerUrl = "https://api.uiam.net")

        @Bean
        open fun oidcProtocolProperties(): OidcProtocolProperties = OidcProtocolProperties(issuerUrl = "https://api.uiam.net")

        @Bean
        open fun dslContext(): DSLContext = Mockito.mock(DSLContext::class.java)

        @Bean
        open fun passwordEncoder(): PasswordEncoder = BCryptPasswordEncoder()

        @Bean
        open fun userDetailsService(): org.springframework.security.core.userdetails.UserDetailsService =
            Mockito.mock(org.springframework.security.core.userdetails.UserDetailsService::class.java)

        @Bean
        open fun authorizationService(): OAuth2AuthorizationService = Mockito.mock(OAuth2AuthorizationService::class.java)

        @Bean
        @Primary
        open fun mockRegisteredClientRepository(): RegisteredClientRepository = Mockito.mock(RegisteredClientRepository::class.java)

        @Bean
        open fun activeTokenService(): IActiveTokenService = Mockito.mock(IActiveTokenService::class.java)

        @Bean
        open fun tenantService(): ITenantService = Mockito.mock(ITenantService::class.java)

        @Bean
        open fun loginAttemptTracker(): ILoginAttemptTracker = Mockito.mock(ILoginAttemptTracker::class.java)

        @Bean
        open fun credentialBaseService(): ICredentialBaseService = Mockito.mock(ICredentialBaseService::class.java)

        @Bean
        open fun jwtDecoder(): org.springframework.security.oauth2.jwt.JwtDecoder =
            Mockito.mock(org.springframework.security.oauth2.jwt.JwtDecoder::class.java)

        @Bean
        open fun tokenExchangeService(): ITokenExchangeService = Mockito.mock(ITokenExchangeService::class.java)

        @Bean
        open fun tenantStatusGuard(): TenantStatusGuard = Mockito.mock(TenantStatusGuard::class.java)

        @Bean
        open fun tenantAwareProviderCustomizer(guard: TenantStatusGuard): TenantAwareProviderCustomizer =
            TenantAwareProviderCustomizer(guard)

        @Bean
        open fun applicationSecretReader(dsl: DSLContext): ApplicationSecretReader = ApplicationSecretReader(dsl)

        @Bean
        open fun applicationJwkSource(): ApplicationJwkSource =
            Mockito.mock(ApplicationJwkSource::class.java).apply {
                Mockito.`when`(getLoginClientJwkSet()).thenReturn(JWKSet())
            }

        @Bean
        open fun oidcLogoutTokenRevoker(): OidcLogoutTokenRevoker = Mockito.mock(OidcLogoutTokenRevoker::class.java)
    }
}
