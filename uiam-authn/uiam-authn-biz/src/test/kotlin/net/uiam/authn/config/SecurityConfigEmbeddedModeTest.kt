package net.uiam.authn.config

import jakarta.servlet.Filter
import jakarta.servlet.FilterChain
import jakarta.servlet.ServletRequest
import jakarta.servlet.ServletResponse
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.Mockito.anyList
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
import org.springframework.security.oauth2.jwt.Jwt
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
import net.uiam.authz.domain.entity.RoleEntity
import net.uiam.authz.repository.RoleRepository
import net.uiam.authz.repository.SubjectRoleRepository
import net.uiam.core.config.EmbeddedModeProperties
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.resp.TenantResp
import net.uiam.core.service.security.MembershipStatusGuard
import net.uiam.core.service.security.TenantStatusGuard
import net.uiam.core.service.system.ITenantService
import net.uiam.core.service.user.ISpaceService

/**
 * SecurityConfig 嵌入式单租户模式 /sysv1 封堵与多租户回归测试。
 *
 * 用真实 [SecurityConfig] 组装默认过滤链验证：
 * - embedded=true：仅 sysv1/health 放行，其余 sysv1（含 sysv1/system、
 *   sysv1/tenants/provision、sysv1/system-info、sysv1/webhooks）一律 denyAll；
 *   /admv1/webhooks 保持原有 tenant_admin 规则不受影响；
 * - embedded=false：原 4 条 sysv1 规则（system/health permitAll、provision 专用规则、
 *   system-info authenticated、sysv1 isSystemAdmin）完全不变。
 */
class SecurityConfigEmbeddedModeTest {

    private var context: AnnotationConfigApplicationContext? = null

    @AfterEach
    fun tearDown() {
        context?.close()
        context = null
        SecurityContextHolder.clearContext()
        RequestContext.clear()
    }

    private fun startContext(embeddedEnabled: Boolean): Filter {
        val ctx = AnnotationConfigApplicationContext()
        ctx.register(TestConfig::class.java)
        ctx.registerBean(
            "embeddedModeProperties",
            EmbeddedModeProperties::class.java,
            java.util.function.Supplier {
                EmbeddedModeProperties(
                    enabled = embeddedEnabled,
                    tenantCode = "default",
                    adminPassword = if (embeddedEnabled) "AdminPass123!" else "",
                    brokerClientId = if (embeddedEnabled) "embedded-broker" else "",
                    brokerClientSecret = if (embeddedEnabled) "s".repeat(32) else "",
                )
            },
        )
        ctx.register(SecurityConfig::class.java)
        ctx.refresh()
        context = ctx
        stubUsersAndTenants(ctx)
        return ctx.getBean("springSecurityFilterChain", Filter::class.java)
    }

    private fun stubUsersAndTenants(ctx: AnnotationConfigApplicationContext) {
        val jwtDecoder = ctx.getBean(JwtDecoder::class.java)
        val tenantService = ctx.getBean(ITenantService::class.java)
        val subjectRoleRepository = ctx.getBean(SubjectRoleRepository::class.java)
        val roleRepository = ctx.getBean(RoleRepository::class.java)

        `when`(tenantService.getTenantById(1L)).thenReturn(
            TenantResp(id = "sys-uuid", internalId = 1L, code = "system", name = "System")
        )
        `when`(tenantService.getTenantById(10L)).thenReturn(
            TenantResp(id = "def-uuid", internalId = 10L, code = "default", name = "Default")
        )

        val systemAdminRole = RoleEntity(id = 101L, code = "system_admin", name = "System Admin")
        val tenantAdminRole = RoleEntity(id = 102L, code = "tenant_admin", name = "Tenant Admin")
        val provisionerRole = RoleEntity(id = 103L, code = "tenant_provisioner", name = "Provisioner")
        val plainUserRole = RoleEntity(id = 104L, code = "user", name = "User")

        `when`(subjectRoleRepository.selectAllEffectiveRoles(1001L)).thenReturn(listOf(systemAdminRole))
        `when`(subjectRoleRepository.selectAllEffectiveRoles(1002L)).thenReturn(listOf(tenantAdminRole))
        `when`(subjectRoleRepository.selectAllEffectiveRoles(1003L)).thenReturn(listOf(provisionerRole))
        `when`(subjectRoleRepository.selectAllEffectiveRoles(1004L)).thenReturn(listOf(plainUserRole))

        `when`(roleRepository.findRolesWithAncestors(listOf(systemAdminRole))).thenReturn(listOf(systemAdminRole))
        `when`(roleRepository.findRolesWithAncestors(listOf(tenantAdminRole))).thenReturn(listOf(tenantAdminRole))
        `when`(roleRepository.findRolesWithAncestors(listOf(provisionerRole))).thenReturn(listOf(provisionerRole))
        `when`(roleRepository.findRolesWithAncestors(listOf(plainUserRole))).thenReturn(listOf(plainUserRole))
        `when`(roleRepository.findPermissionsByRoleIds(anyList())).thenReturn(emptyList())

        val systemAdminJwt = Jwt.withTokenValue("tok-sysadmin").header("alg", "none").subject("u-sys")
            .claim("user_id", 1001L).claim("tenant_id", 1L).build()
        val tenantAdminJwt = Jwt.withTokenValue("tok-tadmin").header("alg", "none").subject("u-tadm")
            .claim("user_id", 1002L).claim("tenant_id", 10L).build()
        val provisionerJwt = Jwt.withTokenValue("tok-prov").header("alg", "none").subject("sa-prov")
            .claim("principal_type", "machine").claim("membership_id", 1003L).claim("tenant_id", 1L).build()
        val plainUserJwt = Jwt.withTokenValue("tok-user").header("alg", "none").subject("u-plain")
            .claim("user_id", 1004L).claim("tenant_id", 10L).build()

        `when`(jwtDecoder.decode("tok-sysadmin")).thenReturn(systemAdminJwt)
        `when`(jwtDecoder.decode("tok-tadmin")).thenReturn(tenantAdminJwt)
        `when`(jwtDecoder.decode("tok-prov")).thenReturn(provisionerJwt)
        `when`(jwtDecoder.decode("tok-user")).thenReturn(plainUserJwt)
    }

    private fun statusOf(chain: Filter, method: String, path: String, bearer: String? = null): Int {
        SecurityContextHolder.clearContext()
        RequestContext.clear()
        val request = MockHttpServletRequest(method, path).apply {
            contentType = "application/json"
            if (bearer != null) {
                addHeader(HttpHeaders.AUTHORIZATION, "Bearer $bearer")
            }
        }
        val response = MockHttpServletResponse()
        chain.doFilter(request, response, MockFilterChain())
        return response.status
    }

    @Test
    fun `embedded mode denies sysv1 system, provision, system-info, and webhooks while permitting sysv1 health and preserving admv1 webhooks`() {
        val chain = startContext(embeddedEnabled = true)

        // /sysv1/health/** stays permitted
        assertEquals(200, statusOf(chain, "GET", "/sysv1/health"))
        assertEquals(200, statusOf(chain, "GET", "/sysv1/health/live"))

        // /sysv1/system/** is denied (both anonymous and authenticated system_admin)。
        // 注：/sysv1/system/** 在 JwtAuthenticationFilter 的公开路径清单内（跳过 JWT 解析），
        // 本测试上下文未装配 TenantResolverFilter（真实部署里它先于安全链出 404），因此
        // denyAll 面对的是匿名认证 → 401；带有效 JWT 也一样落在 401——两种状态码都等于拒绝。
        val anonInit = statusOf(chain, "POST", "/sysv1/system/init")
        assertTrue(anonInit == 401 || anonInit == 403, "anonymous /sysv1/system/init must be denied, got $anonInit")
        val sysadminInit = statusOf(chain, "POST", "/sysv1/system/init", bearer = "tok-sysadmin")
        assertTrue(sysadminInit == 401 || sysadminInit == 403, "authenticated /sysv1/system/init must be denied, got $sysadminInit")

        // /sysv1/webhooks, /sysv1/tenants/provision, /sysv1/system-info are all denied
        assertEquals(403, statusOf(chain, "GET", "/sysv1/webhooks", bearer = "tok-sysadmin"))
        assertEquals(403, statusOf(chain, "POST", "/sysv1/tenants/provision", bearer = "tok-prov"))
        assertEquals(403, statusOf(chain, "GET", "/sysv1/system-info", bearer = "tok-user"))

        // /admv1/webhooks preserves existing /admv1/** rule: tenant_admin allowed, plain user 403, anon 401
        assertEquals(200, statusOf(chain, "GET", "/admv1/webhooks", bearer = "tok-tadmin"))
        assertEquals(403, statusOf(chain, "GET", "/admv1/webhooks", bearer = "tok-user"))
        val anonAdmv1 = statusOf(chain, "GET", "/admv1/webhooks")
        assertTrue(anonAdmv1 == 401 || anonAdmv1 == 403, "anonymous /admv1/webhooks must be rejected, got $anonAdmv1")
    }

    @Test
    fun `embedded mode OFF keeps all four existing sysv1 rules unchanged`() {
        val chain = startContext(embeddedEnabled = false)

        // 1. /sysv1/system/** and /sysv1/health/** permitAll
        assertEquals(200, statusOf(chain, "POST", "/sysv1/system/init"))
        assertEquals(200, statusOf(chain, "GET", "/sysv1/health"))
        assertEquals(200, statusOf(chain, "GET", "/sysv1/health/live"))

        // 2. /sysv1/tenants/provision allows tenant_provisioner and denies tenant_admin
        assertEquals(200, statusOf(chain, "POST", "/sysv1/tenants/provision", bearer = "tok-prov"))
        assertEquals(403, statusOf(chain, "POST", "/sysv1/tenants/provision", bearer = "tok-tadmin"))

        // 3. /sysv1/system-info requires authentication (any authenticated user allowed, anon rejected)
        val anonSysInfo = statusOf(chain, "GET", "/sysv1/system-info")
        assertTrue(anonSysInfo == 401 || anonSysInfo == 403, "anonymous /sysv1/system-info must be rejected, got $anonSysInfo")
        assertEquals(200, statusOf(chain, "GET", "/sysv1/system-info", bearer = "tok-user"))

        // 4. /sysv1/** requires RequestContext.isSystemAdmin() (system tenant authenticated allowed, regular tenant denied)
        assertEquals(200, statusOf(chain, "GET", "/sysv1/webhooks", bearer = "tok-sysadmin"))
        assertEquals(403, statusOf(chain, "GET", "/sysv1/webhooks", bearer = "tok-tadmin"))
    }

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
        open fun tenantService(): ITenantService = mock(ITenantService::class.java)

        @Bean
        open fun spaceContextFilter(
            tenantService: ITenantService,
            resolvers: ObjectProvider<HandlerExceptionResolver>,
        ): SpaceContextFilter = SpaceContextFilter(
            SubdomainTenantResolver("uiam.net"),
            mock(ISpaceService::class.java),
            tenantService,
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
