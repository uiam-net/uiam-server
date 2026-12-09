package net.uiam.authn.config

import jakarta.servlet.Filter
import jakarta.servlet.FilterChain
import jakarta.servlet.ServletRequest
import jakarta.servlet.ServletResponse
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.springframework.beans.factory.ObjectProvider
import org.springframework.context.annotation.AnnotationConfigApplicationContext
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.mock.web.MockFilterChain
import org.springframework.mock.web.MockHttpServletRequest
import org.springframework.mock.web.MockHttpServletResponse
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.oauth2.jwt.JwtDecoder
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

/**
 * 社交绑定自助端点的放行边界（R16）：
 *
 * 用真实 [SecurityConfig] 组装默认过滤链，验证 `/v1/connectors` 前缀下——
 * - 绑定 / 解绑 / 列举社交身份**必须登录**（目标身份由控制器比对 JWT 的 identity_uuid）；
 * - 社交登录链路（callback / auth-url / connector 列表）保持匿名可达（登录页无 JWT）。
 *
 * 规则必须排在 `/v1/connectors` 通配 permitAll 之前（先匹配先生效），本测试即防它被挪后。
 * 无 Controller 注册：放行 = 请求穿过授权过滤器到达链尾（200）；拒绝 = 授权层 401/403。
 */
class SecurityConfigSocialBindEndpointsTest {

    private lateinit var context: AnnotationConfigApplicationContext
    private lateinit var securityFilterChain: Filter

    @BeforeEach
    fun setUp() {
        context = AnnotationConfigApplicationContext(TestConfig::class.java, SecurityConfig::class.java)
        securityFilterChain = context.getBean("springSecurityFilterChain", Filter::class.java)
    }

    @AfterEach
    fun tearDown() {
        context.close()
        SecurityContextHolder.clearContext()
    }

    /** 放行 → 穿过整条链到链尾（200）；被拦 → 授权层 401/403，不触达链尾 */
    private fun statusOf(method: String, path: String): Int {
        val request = MockHttpServletRequest(method, path).apply { contentType = "application/json" }
        val response = MockHttpServletResponse()
        securityFilterChain.doFilter(request, response, MockFilterChain())
        return response.status
    }

    private fun assertRejected(method: String, path: String) {
        val status = statusOf(method, path)
        assertTrue(status == 401 || status == 403, "$method $path 必须登录后才能访问，实得 $status")
    }

    @Test
    fun `bind requires authentication`() {
        assertRejected("POST", "/v1/connectors/google/bind")
    }

    @Test
    fun `unbind requires authentication`() {
        assertRejected("DELETE", "/v1/connectors/google/bind")
    }

    @Test
    fun `listing social identities requires authentication`() {
        assertRejected("GET", "/v1/connectors/identities")
    }

    @Test
    fun `social login endpoints stay public`() {
        assertEquals(200, statusOf("POST", "/v1/connectors/google/callback"))
        assertEquals(200, statusOf("POST", "/v1/connectors/google/login"))
        assertEquals(200, statusOf("GET", "/v1/connectors/google/auth-url"))
        assertEquals(200, statusOf("GET", "/v1/connectors"))
    }

    /**
     * 最小上下文：依赖 bean（全 mock）+ 注册 [SecurityConfig] 配置类本身，真实过滤链逻辑零复制。
     * 与 SecurityConfigHeaderUserinfoAccessTest.TestConfig 同构。
     */
    @Configuration
    @EnableWebSecurity
    open class TestConfig {

        @Bean
        open fun csrfProperties(): CsrfProperties = CsrfProperties()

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

        /** SecurityConfig @Autowired connectorRateLimitFilter：纯直通占位（本测试不涉及社交限流路径） */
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
