package net.uiam.authn.filter

import jakarta.servlet.FilterChain
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.DisplayName
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.Mockito
import org.mockito.Mockito.`when`
import org.springframework.beans.factory.ObjectProvider
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.core.context.SecurityContextImpl
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken
import org.springframework.web.servlet.HandlerExceptionResolver
import net.uiam.authn.config.SecurityConfig
import net.uiam.core.context.RequestContext
import net.uiam.core.context.UserContext
import net.uiam.core.exception.TenantMismatchException
import net.uiam.core.service.system.ITenantService
import net.uiam.core.service.user.ISpaceService
import java.time.Instant

/**
 * B9 外锚定执行令牌双层隔离守卫测试：
 * 1. [SecurityConfig.isExternalExecutionToken] 拒绝 `external_execution=true` 与非内置 `principal_type`；
 * 2. [SpaceContextFilter] 拒绝 `external_execution=true` 及携带非数字外部 UUID `tenant_id` 的 JWT，
 *    防止落回「jwtTenantId == null → 回退信任 X-Tenant-Id header」分支。
 */
@Suppress("UNCHECKED_CAST")
@DisplayName("ExternalExecutionTokenGuard - B9 隔离守卫")
class ExternalExecutionTokenGuardTest {

    private val subdomainTenantResolver = Mockito.mock(SubdomainTenantResolver::class.java)
    private val spaceService = Mockito.mock(ISpaceService::class.java)
    private val tenantService = Mockito.mock(ITenantService::class.java)
    private val resolverProvider = Mockito.mock(ObjectProvider::class.java) as ObjectProvider<HandlerExceptionResolver>
    private val filter = SpaceContextFilter(subdomainTenantResolver, spaceService, tenantService, resolverProvider)

    private val request = Mockito.mock(HttpServletRequest::class.java)
    private val response = Mockito.mock(HttpServletResponse::class.java)

    private fun jwt(claims: Map<String, Any>): Jwt =
        Jwt.withTokenValue("tok")
            .header("alg", "RS256")
            .issuedAt(Instant.now())
            .expiresAt(Instant.now().plusSeconds(900))
            .claims { it.putAll(claims) }
            .build()

    @BeforeEach
    fun setUp() {
        RequestContext.clear()
        UserContext.clear()
        SecurityContextHolder.clearContext()
        `when`(subdomainTenantResolver.resolveSpaceFromHost(Mockito.anyString())).thenReturn(null)
        `when`(resolverProvider.getIfAvailable()).thenReturn(null)
        `when`(request.requestURI).thenReturn("/admv1/users")
        `when`(request.serverName).thenReturn("localhost")
    }

    @AfterEach
    fun tearDown() {
        RequestContext.clear()
        UserContext.clear()
        SecurityContextHolder.clearContext()
    }

    @Test
    fun `SpaceContextFilter rejects external_execution jwt even when X-Tenant-Id header is present`() {
        val token = jwt(
            mapOf(
                "sub" to "lexcorp-saas",
                "principal_type" to "workflow-runner",
                "external_execution" to true,
                "tenant_id" to "0195a000-0000-7000-8000-000000000099"
            )
        )
        SecurityContextHolder.setContext(SecurityContextImpl(JwtAuthenticationToken(token)))
        `when`(request.getHeader("X-Tenant-Id")).thenReturn("1")

        assertThrows<TenantMismatchException> {
            filter.doFilter(request, response, FilterChain { _, _ -> })
        }
    }

    @Test
    fun `SpaceContextFilter rejects non-numeric external tenant_id jwt instead of falling back to header`() {
        val token = jwt(
            mapOf(
                "sub" to "lexcorp-saas",
                "tenant_id" to "0195a000-0000-7000-8000-000000000099"
            )
        )
        SecurityContextHolder.setContext(SecurityContextImpl(JwtAuthenticationToken(token)))
        `when`(request.getHeader("X-Tenant-Id")).thenReturn("1")

        assertThrows<TenantMismatchException> {
            filter.doFilter(request, response, FilterChain { _, _ -> })
        }
    }

    @Test
    fun `SecurityConfig flags external execution tokens and allows builtin principal types`() {
        assertTrue(
            SecurityConfig.isExternalExecutionToken(
                jwt(mapOf("sub" to "lexcorp-saas", "external_execution" to true, "principal_type" to "workflow-runner"))
            )
        )
        assertTrue(
            SecurityConfig.isExternalExecutionToken(
                jwt(mapOf("sub" to "lexcorp-saas", "principal_type" to "chat-session"))
            )
        )
        assertTrue(
            SecurityConfig.isExternalExecutionToken(
                jwt(mapOf("sub" to "lexcorp-saas", "principal_type" to "preset-sync"))
            )
        )
        assertFalse(SecurityConfig.isExternalExecutionToken(jwt(mapOf("sub" to "alice", "user_id" to "1001"))))
        assertFalse(SecurityConfig.isExternalExecutionToken(jwt(mapOf("sub" to "svc", "principal_type" to "machine"))))
        assertFalse(SecurityConfig.isExternalExecutionToken(jwt(mapOf("sub" to "ag", "principal_type" to "agent"))))
        assertFalse(SecurityConfig.isExternalExecutionToken(jwt(mapOf("sub" to "cl", "principal_type" to "client"))))
    }
}
