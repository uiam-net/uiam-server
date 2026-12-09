package net.uiam.authn.config

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.springframework.http.HttpHeaders
import org.springframework.mock.web.MockHttpServletRequest
import org.springframework.web.cors.CorsConfiguration
import org.springframework.web.cors.UrlBasedCorsConfigurationSource
import net.uiam.agent.security.McpAccessGuard
import net.uiam.authn.filter.PersonalApiKeyAuthFilter
import net.uiam.authn.filter.SpaceContextFilter
import net.uiam.authn.repository.ApplicationRepository
import net.uiam.authn.service.ITokenBlacklistService
import net.uiam.authz.repository.RoleRepository
import net.uiam.authz.repository.SubjectRoleRepository

/**
 * CORS 配置消费测试（integration-scenarios 078）：
 * `uiam.security.cors` 生效——精确 origin 白名单、"*" 走 originPattern、
 * enabled=false 不注册任何规则、启用但未配来源 fail-fast。
 */
class SecurityConfigCorsTest {

    private fun securityConfig(cors: CorsProperties): SecurityConfig = SecurityConfig(
        CsrfProperties(),
        cors,
        mock(SubjectRoleRepository::class.java),
        mock(RoleRepository::class.java),
        mock(SpaceContextFilter::class.java),
        mock(PersonalApiKeyAuthFilter::class.java),
        mock(ApplicationRepository::class.java),
        mock(ITokenBlacklistService::class.java),
        mock(net.uiam.core.service.security.TenantStatusGuard::class.java),
        mock(McpAccessGuard::class.java)
    )

    private fun crossOriginRequest(): MockHttpServletRequest =
        MockHttpServletRequest("GET", "/api/v1/users").apply {
            addHeader(HttpHeaders.ORIGIN, "http://localhost:3000")
        }

    @Test
    fun `enabled with empty origins fails fast`() {
        assertThrows(IllegalStateException::class.java) {
            CorsProperties(enabled = true, allowedOrigins = emptyList()).validate()
        }
    }

    @Test
    fun `disabled with empty origins is fine and registers no cors rules`() {
        val source = securityConfig(CorsProperties(enabled = false))
            .corsConfigurationSource() as UrlBasedCorsConfigurationSource

        assertNull(source.getCorsConfiguration(crossOriginRequest()), "未启用 CORS 时不放行任何跨域请求")
    }

    @Test
    fun `exact origins are whitelisted and unknown origins rejected`() {
        val cors = CorsProperties(
            enabled = true,
            allowedOrigins = listOf("http://localhost:3000", "http://acme.localhost:3001")
        )
        val source = securityConfig(cors).corsConfigurationSource() as UrlBasedCorsConfigurationSource

        val config = source.getCorsConfiguration(crossOriginRequest())
        assertNotNull(config)
        assertEquals("http://localhost:3000", config!!.checkOrigin("http://localhost:3000"))
        assertEquals("http://acme.localhost:3001", config.checkOrigin("http://acme.localhost:3001"))
        assertNull(config.checkOrigin("http://evil.example.com"), "白名单外的来源不得放行")
    }

    @Test
    fun `explicit wildcard falls back to origin pattern for credentials compatibility`() {
        val cors = CorsProperties(enabled = true, allowedOrigins = listOf("*"))
        val source = securityConfig(cors).corsConfigurationSource() as UrlBasedCorsConfigurationSource

        val config = source.getCorsConfiguration(crossOriginRequest())
        assertNotNull(config)
        assertNotNull(config!!.checkOrigin("http://anything.example.com"), "\"*\" 显式配置时按 pattern 放行（等价旧行为）")
        assertEquals(listOf("*"), config.allowedOriginPatterns)
        org.junit.jupiter.api.Assertions.assertTrue(
            config.allowedOrigins.isNullOrEmpty(), "通配不再落入精确 origin 列表"
        )
    }

    @Test
    fun `credentials and methods flow from properties`() {
        val cors = CorsProperties(
            enabled = true,
            allowedOrigins = listOf("http://localhost:3000"),
            allowCredentials = false,
            allowedMethods = listOf("GET", "POST")
        )
        val source = securityConfig(cors).corsConfigurationSource() as UrlBasedCorsConfigurationSource

        val config: CorsConfiguration = source.getCorsConfiguration(crossOriginRequest())!!
        assertEquals(false, config.allowCredentials)
        assertEquals(setOf("GET", "POST"), config.allowedMethods?.toSet())
    }
}
