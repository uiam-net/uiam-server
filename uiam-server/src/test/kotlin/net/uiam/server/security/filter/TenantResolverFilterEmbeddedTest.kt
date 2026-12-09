package net.uiam.server.security.filter

import jakarta.servlet.FilterChain
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.Mockito.any
import org.mockito.Mockito.isNull
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.times
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.mockito.kotlin.anyOrNull
import org.springframework.beans.factory.ObjectProvider
import org.springframework.mock.web.MockHttpServletRequest
import org.springframework.mock.web.MockHttpServletResponse
import org.springframework.web.cors.UrlBasedCorsConfigurationSource
import org.springframework.web.servlet.HandlerExceptionResolver
import org.springframework.web.servlet.ModelAndView
import net.uiam.core.config.EmbeddedModeProperties
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.resp.TenantResp
import net.uiam.core.service.system.ITenantResolverService
import net.uiam.core.service.user.ISpaceService
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * TenantResolverFilter 豁免路径修复（全模式）与嵌入式单租户模式封堵/兜底测试。
 *
 * 覆盖：
 * - P0 豁免清单：broker、agents、decisions、authz、mcp、outbound-oauth callback
 *   在开关态均免租户头直通；非豁免路径保持原语义；
 * - 嵌入式开启：sysv1（除 sysv1/health）返回 404 resource_not_found；
 *   /sysv1/health 与 /sysv1/health/live 放行；/admv1/webhooks 保持豁免不阻断；
 * - 嵌入式兜底与缓存：无租户头回退到内置租户并发布 RequestContext（finally 清理），
 *   成功解析后缓存于 @Volatile 字段避免重复查库；启动期租户未就绪软失败 404 且不缓存 miss；
 * - 嵌入式跨租户拒绝：X-Tenant-Code / X-Tenant-Id / tenant_code / tenantCode / tenant_id
 *   指向非内置租户一律 403 access_denied；
 * - 嵌入式关闭：sysv1 行为完全回归兼容（sysv1/system 豁免，其余解析 system 租户）。
 */
class TenantResolverFilterEmbeddedTest {

    private val tenantResolverService: ITenantResolverService = mock(ITenantResolverService::class.java)
    private val spaceService: ISpaceService = mock(ISpaceService::class.java)
    private val resolver: HandlerExceptionResolver = mock(HandlerExceptionResolver::class.java)

    private val defaultTenantUuid = "01971d83-86fa-72d7-84e2-000000000100"
    private val foreignTenantUuid = "01971d83-86fa-72d7-84e2-000000000999"
    private val systemTenantUuid = "01971d83-86fa-72d7-84e2-000000000001"

    @AfterEach
    fun tearDown() {
        RequestContext.clear()
    }

    private fun defaultTenant(): TenantResp = TenantResp(
        id = defaultTenantUuid,
        internalId = 100L,
        code = "default",
        name = "Default Workspace",
    )

    private fun systemTenant(): TenantResp = TenantResp(
        id = systemTenantUuid,
        internalId = 1L,
        code = "system",
        name = "System",
    )

    @Suppress("UNCHECKED_CAST")
    private fun resolvers(): ObjectProvider<HandlerExceptionResolver> {
        val provider = mock(ObjectProvider::class.java) as ObjectProvider<HandlerExceptionResolver>
        `when`(provider.ifAvailable).thenReturn(resolver)
        `when`(resolver.resolveException(any(), any(), isNull(), any())).thenReturn(ModelAndView())
        return provider
    }

    private fun filter(
        embedded: Boolean,
        tenantCode: String = "default",
        exceptionResolvers: ObjectProvider<HandlerExceptionResolver>? = null,
    ): TenantResolverFilter = TenantResolverFilter(
        tenantResolverService = tenantResolverService,
        spaceService = spaceService,
        corsConfigurationSource = UrlBasedCorsConfigurationSource(),
        exceptionResolvers = exceptionResolvers,
        embeddedProperties = EmbeddedModeProperties(enabled = embedded, tenantCode = tenantCode),
    )

    private fun delegatedProblem(): ProblemException {
        val captured = ArgumentCaptor.forClass(Exception::class.java)
        verify(resolver).resolveException(any(), any(), isNull(), captured.capture())
        return captured.value as ProblemException
    }

    @Test
    fun `exempts broker, agents, decisions, authz, mcp, and outbound-oauth callback paths in all modes`() {
        val exemptPaths = listOf(
            "/v1/broker/agents",
            "/v1/agents/outbound/authorize",
            "/v1/decisions",
            "/v1/authz/check",
            "/mcp",
            "/mcp/sse",
            "/v1/outbound-oauth/callback",
        )

        for (embedded in listOf(false, true)) {
            val f = filter(embedded = embedded)
            for (p in exemptPaths) {
                assertTrue(
                    f.shouldNotFilter(MockHttpServletRequest("POST", p)),
                    "expected exempt (embedded=$embedded): $p"
                )
            }
            assertFalse(
                f.shouldNotFilter(MockHttpServletRequest("GET", "/v1/announcements")),
                "non-exempt path must still be filtered (embedded=$embedded)"
            )
            assertFalse(
                f.shouldNotFilter(MockHttpServletRequest("GET", "/v1/some-tenant-endpoint")),
                "non-exempt path must still be filtered (embedded=$embedded)"
            )
        }

        // Non-exempt path without tenant header still fails with 400 when embedded mode is OFF
        val offFilter = filter(embedded = false)
        var chainInvoked = false
        val resp = MockHttpServletResponse()
        offFilter.doFilter(MockHttpServletRequest("GET", "/v1/announcements"), resp, FilterChain { _, _ -> chainInvoked = true })
        assertFalse(chainInvoked)
        assertEquals(400, resp.status)
    }

    @Test
    fun `embedded mode blocks sysv1 system init with 404 via unified error exit`() {
        val f = filter(embedded = true, exceptionResolvers = resolvers())
        val req = MockHttpServletRequest("POST", "/sysv1/system/init")
        val resp = MockHttpServletResponse()
        var chainInvoked = false

        assertFalse(f.shouldNotFilter(req), "/sysv1/system/init must be intercepted in embedded mode")
        f.doFilter(req, resp, FilterChain { _, _ -> chainInvoked = true })

        assertFalse(chainInvoked)
        val problem = delegatedProblem()
        assertEquals("resource_not_found", problem.code)

        // Without MVC resolver fallback, HTTP status is 404 directly
        val statusOnlyResp = MockHttpServletResponse()
        filter(embedded = true).doFilter(MockHttpServletRequest("POST", "/sysv1/system/init"), statusOnlyResp, FilterChain { _, _ -> chainInvoked = true })
        assertFalse(chainInvoked)
        assertEquals(404, statusOnlyResp.status)
    }

    @Test
    fun `embedded mode blocks sysv1 webhooks with 404 while admv1 webhooks passes through`() {
        val f = filter(embedded = true)

        val sysReq = MockHttpServletRequest("GET", "/sysv1/webhooks")
        val sysResp = MockHttpServletResponse()
        var sysChainInvoked = false
        assertFalse(f.shouldNotFilter(sysReq))
        f.doFilter(sysReq, sysResp, FilterChain { _, _ -> sysChainInvoked = true })
        assertFalse(sysChainInvoked)
        assertEquals(404, sysResp.status)

        val admReq = MockHttpServletRequest("GET", "/admv1/webhooks")
        val admResp = MockHttpServletResponse()
        var admChainInvoked = false
        assertTrue(f.shouldNotFilter(admReq), "/admv1/webhooks must remain exempt in filter")
        f.doFilter(admReq, admResp, FilterChain { _, _ -> admChainInvoked = true })
        assertTrue(admChainInvoked)
    }

    @Test
    fun `embedded mode allows sysv1 health and nested health paths without tenant lookup`() {
        val f = filter(embedded = true)

        for (healthPath in listOf("/sysv1/health", "/sysv1/health/live")) {
            val req = MockHttpServletRequest("GET", healthPath)
            val resp = MockHttpServletResponse()
            var chainInvoked = false
            assertTrue(f.shouldNotFilter(req), "expected exempt in embedded mode: $healthPath")
            f.doFilter(req, resp, FilterChain { _, _ -> chainInvoked = true })
            assertTrue(chainInvoked, "$healthPath must pass through filter chain")
        }

        // Lookalike prefix outside /sysv1/health/** must still be blocked
        val lookalikeReq = MockHttpServletRequest("GET", "/sysv1/healthcheck")
        val lookalikeResp = MockHttpServletResponse()
        var lookalikeChainInvoked = false
        assertFalse(f.shouldNotFilter(lookalikeReq))
        f.doFilter(lookalikeReq, lookalikeResp, FilterChain { _, _ -> lookalikeChainInvoked = true })
        assertFalse(lookalikeChainInvoked)
        assertEquals(404, lookalikeResp.status)

        verify(tenantResolverService, never()).getTenantByCode(anyOrNull())
    }

    @Test
    fun `embedded mode falls back to default tenant on tenant-less request, publishes RequestContext, and caches resolution`() {
        `when`(tenantResolverService.getTenantByCode("default")).thenReturn(defaultTenant())
        val f = filter(embedded = true)

        var seenTenantId: Long? = null
        var seenTenantCode: String? = null
        val resp1 = MockHttpServletResponse()
        f.doFilter(MockHttpServletRequest("GET", "/v1/some-tenant-endpoint"), resp1, FilterChain { _, _ ->
            seenTenantId = RequestContext.getTenantId()
            seenTenantCode = RequestContext.getTenantCode()
        })

        assertEquals(100L, seenTenantId)
        assertEquals("default", seenTenantCode)
        assertNull(RequestContext.getTenantId(), "RequestContext must be cleared in finally")
        assertEquals("", RequestContext.getTenantCode())

        // Second request uses @Volatile cache without redundant DB lookup
        var seenTenantId2: Long? = null
        f.doFilter(MockHttpServletRequest("GET", "/v1/some-tenant-endpoint"), MockHttpServletResponse(), FilterChain { _, _ ->
            seenTenantId2 = RequestContext.getTenantId()
        })
        assertEquals(100L, seenTenantId2)
        verify(tenantResolverService, times(1)).getTenantByCode("default")
    }

    @Test
    fun `embedded mode fails soft with 404 when embedded tenant is not bootstrapped yet and does not cache miss`() {
        `when`(tenantResolverService.getTenantByCode("default")).thenReturn(null)
        val f = filter(embedded = true)

        val resp1 = MockHttpServletResponse()
        var chainInvoked1 = false
        f.doFilter(MockHttpServletRequest("GET", "/v1/some-tenant-endpoint"), resp1, FilterChain { _, _ -> chainInvoked1 = true })
        assertFalse(chainInvoked1)
        assertEquals(404, resp1.status)

        // Once bootstrap creates the embedded tenant, the next request retries and succeeds
        `when`(tenantResolverService.getTenantByCode("default")).thenReturn(defaultTenant())
        var seenTenantId: Long? = null
        val resp2 = MockHttpServletResponse()
        f.doFilter(MockHttpServletRequest("GET", "/v1/some-tenant-endpoint"), resp2, FilterChain { _, _ ->
            seenTenantId = RequestContext.getTenantId()
        })
        assertEquals(100L, seenTenantId)
        verify(tenantResolverService, times(2)).getTenantByCode("default")
    }

    @Test
    fun `embedded mode rejects foreign tenant headers and query parameters with 403 and accepts matching ones`() {
        `when`(tenantResolverService.getTenantByCode("default")).thenReturn(defaultTenant())
        val f = filter(embedded = true)

        val foreignRequests = listOf(
            "X-Tenant-Code header" to MockHttpServletRequest("GET", "/v1/some-tenant-endpoint").apply {
                addHeader("X-Tenant-Code", "other")
            },
            "X-Tenant-Id header" to MockHttpServletRequest("GET", "/v1/some-tenant-endpoint").apply {
                addHeader("X-Tenant-Id", foreignTenantUuid)
            },
            "tenant_code param" to MockHttpServletRequest("GET", "/v1/some-tenant-endpoint").apply {
                addParameter("tenant_code", "other")
            },
            "tenantCode param" to MockHttpServletRequest("GET", "/v1/some-tenant-endpoint").apply {
                addParameter("tenantCode", "other")
            },
            "tenant_id param" to MockHttpServletRequest("GET", "/v1/some-tenant-endpoint").apply {
                addParameter("tenant_id", foreignTenantUuid)
            },
        )

        for ((label, req) in foreignRequests) {
            val resp = MockHttpServletResponse()
            var chainInvoked = false
            f.doFilter(req, resp, FilterChain { _, _ -> chainInvoked = true })
            assertFalse(chainInvoked, "$label must be rejected")
            assertEquals(403, resp.status, "$label must return 403")
        }

        // Verify problem+json error code via unified exit
        val problemFilter = filter(embedded = true, exceptionResolvers = resolvers())
        val foreignReq = MockHttpServletRequest("GET", "/v1/some-tenant-endpoint").apply {
            addHeader("X-Tenant-Code", "other")
        }
        problemFilter.doFilter(foreignReq, MockHttpServletResponse(), FilterChain { _, _ -> })
        assertEquals("access_denied", delegatedProblem().code)

        // Matching embedded tenant headers/params succeed and publish embedded tenant
        val matchingRequests = listOf(
            MockHttpServletRequest("GET", "/v1/some-tenant-endpoint").apply {
                addHeader("X-Tenant-Code", "default")
            },
            MockHttpServletRequest("GET", "/v1/some-tenant-endpoint").apply {
                addHeader("X-Tenant-Id", defaultTenantUuid)
            },
            MockHttpServletRequest("GET", "/v1/some-tenant-endpoint").apply {
                addParameter("tenant_code", "default")
            },
        )
        for (req in matchingRequests) {
            var seenTenantId: Long? = null
            f.doFilter(req, MockHttpServletResponse(), FilterChain { _, _ ->
                seenTenantId = RequestContext.getTenantId()
            })
            assertEquals(100L, seenTenantId)
        }
    }

    @Test
    fun `embedded mode OFF keeps sysv1 behavior unchanged`() {
        `when`(tenantResolverService.getTenantByCode("system")).thenReturn(systemTenant())
        val f = filter(embedded = false)

        // /sysv1/system/init remains exempt from TenantResolverFilter
        val initReq = MockHttpServletRequest("POST", "/sysv1/system/init")
        assertTrue(f.shouldNotFilter(initReq))
        var initChainInvoked = false
        f.doFilter(initReq, MockHttpServletResponse(), FilterChain { _, _ -> initChainInvoked = true })
        assertTrue(initChainInvoked)

        // /sysv1/webhooks resolves system tenant as before
        val webhookReq = MockHttpServletRequest("GET", "/sysv1/webhooks")
        assertFalse(f.shouldNotFilter(webhookReq))
        var seenTenantId: Long? = null
        var seenTenantCode: String? = null
        f.doFilter(webhookReq, MockHttpServletResponse(), FilterChain { _, _ ->
            seenTenantId = RequestContext.getTenantId()
            seenTenantCode = RequestContext.getTenantCode()
        })
        assertEquals(1L, seenTenantId)
        assertEquals("system", seenTenantCode)
        assertNull(RequestContext.getTenantId())
    }
}
