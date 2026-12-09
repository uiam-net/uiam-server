package net.uiam.authn.config

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.springframework.security.core.authority.SimpleGrantedAuthority
import net.uiam.agent.security.McpAccessGuard
import net.uiam.authn.filter.PersonalApiKeyAuthFilter
import net.uiam.authn.filter.SpaceContextFilter
import net.uiam.authn.repository.ApplicationRepository
import net.uiam.authn.service.ITokenBlacklistService
import net.uiam.authz.repository.RoleRepository
import net.uiam.authz.repository.SubjectRoleRepository
import net.uiam.core.context.RequestContext

/**
 * SecurityConfig 中租户管理员 API 访问策略测试
 *
 * 仅验证 canAccessTenantAdminApi() 的纯逻辑，构造参数全部 mock 占位。
 * 注意：jOOQ 重构后 SecurityConfig 依赖 SubjectRoleRepository / RoleRepository /
 * ApplicationRepository（替代旧的 SubjectRoleStore / IServiceAccountMapper）。
 */
class SecurityConfigTenantAdminAccessTest {

    private val csrfProperties = CsrfProperties()
    private val subjectRoleRepository = mock(SubjectRoleRepository::class.java)
    private val roleRepository = mock(RoleRepository::class.java)
    private val spaceContextFilter = mock(SpaceContextFilter::class.java)
    private val personalApiKeyAuthFilter = mock(PersonalApiKeyAuthFilter::class.java)
    private val applicationStore = mock(ApplicationRepository::class.java)
    private val tokenBlacklistService = mock(ITokenBlacklistService::class.java)
    private val securityConfig = SecurityConfig(
        csrfProperties,
        CorsProperties(),
        subjectRoleRepository,
        roleRepository,
        spaceContextFilter,
        personalApiKeyAuthFilter,
        applicationStore,
        tokenBlacklistService,
        mock(net.uiam.core.service.security.TenantStatusGuard::class.java),
        mock(McpAccessGuard::class.java)
    )

    @AfterEach
    fun cleanupContext() {
        RequestContext.clear()
    }

    @Test
    fun `tenant_admin role with non-system tenant context should be allowed`() {
        RequestContext.setTenant(1001L, "tenant-a")

        val authorities = listOf(SimpleGrantedAuthority("ROLE_tenant_admin"))

        assertTrue(securityConfig.canAccessTenantAdminApi(authorities))
    }

    @Test
    fun `space_admin role with non-system tenant context should be allowed`() {
        RequestContext.setTenant(1001L, "tenant-a")

        val authorities = listOf(SimpleGrantedAuthority("ROLE_space_admin"))

        assertTrue(securityConfig.canAccessTenantAdminApi(authorities))
    }

    @Test
    fun `system_admin role with non-system tenant context should be allowed`() {
        RequestContext.setTenant(1002L, "tenant-b")

        val authorities = listOf(SimpleGrantedAuthority("ROLE_system_admin"))

        assertTrue(securityConfig.canAccessTenantAdminApi(authorities))
    }

    @Test
    fun `tenant_admin role in system tenant context should be allowed`() {
        // tenant_admin no longer restricted by system tenant context;
        // any tenant context (including system) satisfies the tenant admin check
        RequestContext.setTenant(9999L, RequestContext.SYSTEM_TENANT_CODE)

        val authorities = listOf(SimpleGrantedAuthority("ROLE_tenant_admin"))

        assertTrue(securityConfig.canAccessTenantAdminApi(authorities))
    }

    @Test
    fun `system_admin role with system tenant context should be allowed`() {
        RequestContext.setTenant(9999L, RequestContext.SYSTEM_TENANT_CODE)

        val authorities = listOf(SimpleGrantedAuthority("ROLE_system_admin"))

        assertTrue(securityConfig.canAccessTenantAdminApi(authorities))
    }

    @Test
    fun `tenant admin role without tenant context should be denied`() {
        val authorities = listOf(SimpleGrantedAuthority("ROLE_tenant_admin"))

        assertFalse(securityConfig.canAccessTenantAdminApi(authorities))
    }

    @Test
    fun `non-admin role with non-system tenant context should be denied`() {
        RequestContext.setTenant(1003L, "tenant-c")

        val authorities = listOf(SimpleGrantedAuthority("ROLE_user"))

        assertFalse(securityConfig.canAccessTenantAdminApi(authorities))
    }

    @Test
    fun `system_admin role with tenant_id but no tenant_code should be allowed`() {
        // 只设置 tenantId，不设置 tenantCode（模拟 JWT 中只有 tenant_id 的情况）
        RequestContext.setTenantId(1005L)

        val authorities = listOf(SimpleGrantedAuthority("ROLE_system_admin"))

        assertTrue(securityConfig.canAccessTenantAdminApi(authorities))
    }

    @Test
    fun `system_admin role with tenant_code but no tenant_id should be allowed`() {
        // 只设置 tenantCode，不设置 tenantId（模拟通过 Header 传递 tenant_code 的情况）
        RequestContext.setTenantCode("tenant-from-header")

        val authorities = listOf(SimpleGrantedAuthority("ROLE_system_admin"))

        assertTrue(securityConfig.canAccessTenantAdminApi(authorities))
    }
}
