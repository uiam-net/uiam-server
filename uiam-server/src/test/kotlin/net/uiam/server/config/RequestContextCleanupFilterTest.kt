package net.uiam.server.config

import jakarta.servlet.FilterChain
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.Mockito.mock
import org.springframework.mock.web.MockHttpServletRequest
import org.springframework.mock.web.MockHttpServletResponse
import org.springframework.web.cors.CorsConfigurationSource
import net.uiam.core.context.RequestContext
import net.uiam.core.context.UserContext
import net.uiam.core.service.system.ITenantResolverService
import net.uiam.core.service.user.ISpaceService
import net.uiam.server.security.filter.JwtDebugFilter
import net.uiam.server.security.filter.TenantResolverFilter

/**
 * RequestContextCleanupFilter 单测（R13：SAS 链 RequestContext/UserContext 线程残留收口）。
 *
 * 覆盖三条路径：
 * 1. 下游链正常写上下文 → doFilter 结束后二者清空（请求边界收口）；
 * 2. 下游链抛异常 → 异常照常外传且上下文仍被清空（finally 语义）；
 * 3. 注册顺序：cleanup 严格先于 tenantResolver / jwtDebug / jwksCacheControl，
 *    且 URL 模式为全路径通配（覆盖全部路径，含 SAS 的 `/oidc` 前缀豁免路径）。
 */
class RequestContextCleanupFilterTest {

    private fun request(): MockHttpServletRequest = MockHttpServletRequest()

    private fun response(): MockHttpServletResponse = MockHttpServletResponse()

    private fun contextPolluted() {
        RequestContext.setTenantId(42L)
        RequestContext.setTenantCode("tenant-a")
        RequestContext.setUserId(7L)
        RequestContext.setSpaceId(99L)
        UserContext.set(UserContext(tenantId = 42L, tenantCode = "tenant-a", userId = 7L, spaceId = 99L))
    }

    @Test
    fun `downstream context is cleared after chain completes`() {
        val filter = RequestContextCleanupFilter()
        val chain = FilterChain { _, _ -> contextPolluted() }

        filter.doFilter(request(), response(), chain)

        assertNull(RequestContext.getTenantId())
        assertEquals("", RequestContext.getTenantCode())
        assertNull(RequestContext.getUserId())
        assertNull(RequestContext.getSpaceId())
        assertEquals(UserContext(), UserContext.get())
    }

    @Test
    fun `downstream exception propagates and context is still cleared`() {
        val filter = RequestContextCleanupFilter()
        val chain = FilterChain { _, _ ->
            contextPolluted()
            throw IllegalStateException("boom")
        }

        val thrown = assertThrows<IllegalStateException> {
            filter.doFilter(request(), response(), chain)
        }
        assertEquals("boom", thrown.message)

        assertNull(RequestContext.getTenantId())
        assertEquals("", RequestContext.getTenantCode())
        assertNull(RequestContext.getUserId())
        assertNull(RequestContext.getSpaceId())
        assertEquals(UserContext(), UserContext.get())
    }

    @Test
    fun `cleanup registration is strictly ahead of all other registered filters`() {
        val config = FilterConfig()
        val tenantResolverFilter = TenantResolverFilter(
            mock(ITenantResolverService::class.java),
            mock(ISpaceService::class.java),
            mock(CorsConfigurationSource::class.java),
        )

        val cleanup = config.requestContextCleanupFilterRegistration()
        val tenantResolver = config.tenantResolverFilterRegistration(tenantResolverFilter)
        val jwtDebug = config.jwtDebugFilterRegistration(JwtDebugFilter())
        val jwksCache = config.jwksCacheControlFilterRegistration()

        assertTrue(cleanup.order < tenantResolver.order, "cleanup 应先于 tenantResolverFilter")
        assertTrue(cleanup.order < jwtDebug.order, "cleanup 应先于 jwtDebugFilter")
        assertTrue(cleanup.order < jwksCache.order, "cleanup 应先于 jwksCacheControlFilter")
        assertEquals(listOf("/*"), cleanup.urlPatterns.toList(), "cleanup 必须覆盖全部路径（含 /oidc/** 豁免路径）")
    }
}
