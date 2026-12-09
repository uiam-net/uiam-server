package net.uiam.authn.config

import jakarta.servlet.Filter
import jakarta.servlet.FilterChain
import jakarta.servlet.ServletRequest
import jakarta.servlet.ServletResponse
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import org.springframework.beans.factory.ObjectProvider
import org.springframework.context.annotation.AnnotationConfigApplicationContext
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.http.HttpHeaders
import org.springframework.mock.web.MockFilterChain
import org.springframework.mock.web.MockHttpServletRequest
import org.springframework.mock.web.MockHttpServletResponse
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.oauth2.jwt.BadJwtException
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.jwt.JwtDecoder
import org.springframework.security.web.SecurityFilterChain
import org.springframework.security.web.csrf.CsrfFilter
import org.springframework.security.web.savedrequest.RequestCacheAwareFilter
import org.springframework.web.servlet.HandlerExceptionResolver
import net.uiam.agent.security.McpAccessGuard
import net.uiam.authn.filter.PersonalApiKeyAuthFilter
import net.uiam.authn.filter.SpaceContextFilter
import net.uiam.authn.filter.SubdomainTenantResolver
import net.uiam.authn.repository.ApplicationRepository
import net.uiam.authn.repository.CredentialRepository
import net.uiam.authn.service.ITokenBlacklistService
import net.uiam.authn.service.impl.ActiveTokenServiceImpl
import net.uiam.authz.repository.RoleRepository
import net.uiam.authz.repository.SubjectRoleRepository
import net.uiam.core.service.security.MembershipStatusGuard
import net.uiam.core.service.security.TenantStatusGuard
import net.uiam.core.service.system.ITenantService
import net.uiam.core.service.user.ISpaceService
import java.time.Instant

/**
 * Task 6 安全矩阵与无状态 / 零 Cookie / 禁用 RequestCache 守卫测试：
 *
 * 使用真实 [SecurityConfig] 组装默认安全过滤链（含 [net.uiam.authn.filter.JwtAuthenticationFilter]），验证：
 * 1. 注册、邀请、密码重置、验证码、authorize/validate、显式匿名 `/v1/auth` 端点、QR create/poll、
 *    flow-instances、passkey assertion、bridge consume 等公开路径在匿名及携带过期 JWT 时均放行（200）。
 * 2. `/v1/auth/authorize`、`/v1/auth/authorize/params`、`/v1/auth/consent`、
 *    `/v1/authn/qr/sessions/{qrToken}/confirm`、`/v1/authn/qr/sessions/{qrToken}/deny`、
 *    `/v1/magic-link/request`、`/v1/magic-link/verify` 在未认证、过期 token、已拉黑 token 下均返回 401。
 * 3. 安全链强制 `STATELESS`、`requestCache.disable()`、`csrf.disable()`：不创建 `HttpSession`、
 *    不返回 `Set-Cookie`、无 `RequestCacheAwareFilter` / `CsrfFilter`。
 */
class SecurityWhitelistAndStatelessTest {

    private lateinit var context: AnnotationConfigApplicationContext
    private lateinit var securityFilterChain: Filter
    private lateinit var filterChainBean: SecurityFilterChain
    private lateinit var jwtDecoder: JwtDecoder
    private lateinit var tokenBlacklistService: ITokenBlacklistService

    private val validJwt = Jwt.withTokenValue("valid.jwt.token")
        .header("alg", "RS256")
        .subject("alice")
        .jti("jti-valid-1")
        .claim("user_id", 10L)
        .claim("tenant_id", 1L)
        .issuedAt(Instant.now().minusSeconds(60))
        .expiresAt(Instant.now().plusSeconds(600))
        .build()

    private val blacklistedJwt = Jwt.withTokenValue("blacklisted.jwt.token")
        .header("alg", "RS256")
        .subject("alice")
        .jti("jti-revoked-1")
        .claim("user_id", 10L)
        .claim("tenant_id", 1L)
        .issuedAt(Instant.now().minusSeconds(60))
        .expiresAt(Instant.now().plusSeconds(600))
        .build()

    @BeforeEach
    fun setUp() {
        context = AnnotationConfigApplicationContext(TestConfig::class.java, SecurityConfig::class.java)
        securityFilterChain = context.getBean("springSecurityFilterChain", Filter::class.java)
        filterChainBean = context.getBean("defaultSecurityFilterChain", SecurityFilterChain::class.java)
        jwtDecoder = context.getBean(JwtDecoder::class.java)
        tokenBlacklistService = context.getBean(ITokenBlacklistService::class.java)

        `when`(jwtDecoder.decode("expired.jwt.token")).thenThrow(BadJwtException("Jwt expired"))
        `when`(jwtDecoder.decode("valid.jwt.token")).thenReturn(validJwt)
        `when`(jwtDecoder.decode("blacklisted.jwt.token")).thenReturn(blacklistedJwt)
        `when`(tokenBlacklistService.isBlacklisted("jti-revoked-1")).thenReturn(true)
        `when`(tokenBlacklistService.isBlacklisted("jti-valid-1")).thenReturn(false)
    }

    @AfterEach
    fun tearDown() {
        context.close()
        SecurityContextHolder.clearContext()
    }

    private fun execute(
        method: String,
        path: String,
        bearer: String? = null,
    ): Pair<MockHttpServletRequest, MockHttpServletResponse> {
        SecurityContextHolder.clearContext()
        val request = MockHttpServletRequest(method, path).apply {
            contentType = "application/json"
            if (bearer != null) {
                addHeader(HttpHeaders.AUTHORIZATION, "Bearer $bearer")
            }
        }
        val response = MockHttpServletResponse()
        securityFilterChain.doFilter(request, response, MockFilterChain())
        assertNull(request.getSession(false), "$method $path 不得创建 HttpSession")
        assertTrue(response.getHeaders(HttpHeaders.SET_COOKIE).isEmpty(), "$method $path 不得写出 Set-Cookie")
        return request to response
    }

    private fun statusOf(method: String, path: String, bearer: String? = null): Int =
        execute(method, path, bearer).second.status

    @Test
    fun `public endpoints succeed anonymously and tolerate expired bearer token`() {
        val publicEndpoints = listOf(
            "POST" to "/v1/register",
            "POST" to "/v1/invite/abc",
            "POST" to "/v1/user/password/reset/request",
            "POST" to "/v1/user/password/reset/confirm",
            "POST" to "/v1/captcha",
            "POST" to "/v1/captcha/refresh",
            "GET" to "/v1/auth/authorize/validate",
            "GET" to "/v1/auth/login-options",
            "POST" to "/v1/auth/mfa/verify",
            "GET" to "/v1/auth/available-tenants",
            "POST" to "/v1/auth/available-tenants",
            "GET" to "/v1/auth/me",
            "POST" to "/v1/login",
            "POST" to "/v1/login/select-tenant",
            "POST" to "/v1/refresh",
            "POST" to "/v1/authn/qr/sessions",
            "GET" to "/v1/authn/qr/sessions/t1",
            "POST" to "/v1/authn/flow-instances",
            "POST" to "/v1/authn/flow-instances/f1/stages/b1",
            "POST" to "/v1/authn/passkey/assertion/options",
            "POST" to "/v1/authn/passkey/assertion/result",
            "POST" to "/v1/authn/bridge/consume",
        )

        publicEndpoints.forEach { (method, path) ->
            assertEquals(200, statusOf(method, path), "匿名访问 $method $path 应放行 (200)")
            assertEquals(
                200,
                statusOf(method, path, bearer = "expired.jwt.token"),
                "携带过期 JWT 访问公开端点 $method $path 应跳过校验并放行 (200)",
            )
        }
    }

    @Test
    fun `protected authorize consent qr confirm deny and magic-link return 401 when unauthenticated or given expired or blacklisted token`() {
        val protectedEndpoints = listOf(
            "POST" to "/v1/auth/authorize",
            "GET" to "/v1/auth/authorize/params",
            "POST" to "/v1/auth/consent",
            "POST" to "/v1/authn/qr/sessions/t1/confirm",
            "POST" to "/v1/authn/qr/sessions/t1/deny",
            "POST" to "/v1/magic-link/request",
            "POST" to "/v1/magic-link/verify",
        )

        protectedEndpoints.forEach { (method, path) ->
            assertEquals(401, statusOf(method, path), "未认证访问 $method $path 必须返回 401")
            assertEquals(
                401,
                statusOf(method, path, bearer = "expired.jwt.token"),
                "携带过期 JWT 访问 $method $path 必须返回 401",
            )
            assertEquals(
                401,
                statusOf(method, path, bearer = "blacklisted.jwt.token"),
                "携带已拉黑 JWT 访问 $method $path 必须返回 401",
            )
        }
    }

    @Test
    fun `qr sessions method and path mismatch never skips jwt validation`() {
        assertEquals(
            401,
            statusOf("GET", "/v1/authn/qr/sessions", bearer = "expired.jwt.token"),
            "GET /v1/authn/qr/sessions 不得跳过 JWT 校验",
        )
        assertEquals(
            401,
            statusOf("POST", "/v1/authn/qr/sessions/t1", bearer = "expired.jwt.token"),
            "POST /v1/authn/qr/sessions/t1 不得跳过 JWT 校验",
        )
    }

    @Test
    fun `protected authorize consent and qr confirm deny succeed with valid jwt and no csrf token`() {
        val validTokenEndpoints = listOf(
            "POST" to "/v1/auth/authorize",
            "GET" to "/v1/auth/authorize/params",
            "POST" to "/v1/auth/consent",
            "POST" to "/v1/authn/qr/sessions/t1/confirm",
            "POST" to "/v1/authn/qr/sessions/t1/deny",
        )

        validTokenEndpoints.forEach { (method, path) ->
            assertEquals(
                200,
                statusOf(method, path, bearer = "valid.jwt.token"),
                "携带有效 JWT 访问 $method $path 应放行且不受 CSRF 拦截",
            )
        }
    }

    @Test
    fun `security chain disables requestCache and csrf and creates no HttpSession even if csrfProperties has session mode`() {
        assertFalse(
            filterChainBean.filters.any { it is RequestCacheAwareFilter },
            "SecurityConfig 必须禁用 requestCache（不得注册 RequestCacheAwareFilter）",
        )
        assertFalse(
            filterChainBean.filters.any { it is CsrfFilter },
            "SecurityConfig 必须禁用 csrf（即使配置了 CsrfProperties(enabled=true, mode=session) 也不得启用 CsrfFilter）",
        )
    }

    @Configuration
    @EnableWebSecurity
    open class TestConfig {

        // 刻意配置 session 模式 CSRF 属性，验证 SecurityConfig 已彻底无状态化并忽略 session CSRF
        @Bean
        open fun csrfProperties(): CsrfProperties = CsrfProperties(enabled = true, mode = "session")

        @Bean
        open fun corsProperties(): CorsProperties = CorsProperties(enabled = false)

        @Bean
        open fun publicPathsProperties(): PublicPathsProperties = PublicPathsProperties()

        @Bean
        open fun subjectRoleRepository(): SubjectRoleRepository = mock(SubjectRoleRepository::class.java)

        @Bean
        open fun roleRepository(): RoleRepository = mock(RoleRepository::class.java)

        @Bean
        open fun spaceContextFilter(resolvers: ObjectProvider<HandlerExceptionResolver>): SpaceContextFilter = SpaceContextFilter(
            SubdomainTenantResolver("uiam.net"),
            mock(ISpaceService::class.java),
            mock(ITenantService::class.java),
            resolvers,
        )

        @Bean
        open fun personalApiKeyAuthFilter(): PersonalApiKeyAuthFilter = PersonalApiKeyAuthFilter(
            mock(CredentialRepository::class.java),
            mock(RoleRepository::class.java),
            mock(SubjectRoleRepository::class.java),
        )

        @Bean
        open fun applicationStore(): ApplicationRepository = mock(ApplicationRepository::class.java)

        @Bean
        open fun tokenBlacklistService(): ITokenBlacklistService = mock(ITokenBlacklistService::class.java)

        @Bean
        open fun tenantStatusGuard(): TenantStatusGuard = mock(TenantStatusGuard::class.java)

        @Bean
        open fun membershipStatusGuard(): MembershipStatusGuard = mock(MembershipStatusGuard::class.java)

        @Bean
        open fun mcpAccessGuard(): McpAccessGuard = mock(McpAccessGuard::class.java)

        @Bean
        open fun connectorRateLimitFilter(): Filter = object : Filter {
            override fun doFilter(request: ServletRequest, response: ServletResponse, chain: FilterChain) {
                chain.doFilter(request, response)
            }
        }

        @Bean
        open fun jwtDecoder(): JwtDecoder = mock(JwtDecoder::class.java)

        @Bean
        open fun activeTokenService(): ActiveTokenServiceImpl = mock(ActiveTokenServiceImpl::class.java)
    }
}
