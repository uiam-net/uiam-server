package net.uiam.server.security.filter

import jakarta.servlet.FilterChain
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.Mockito.any
import org.mockito.Mockito.isNull
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.springframework.beans.factory.ObjectProvider
import org.springframework.mock.web.MockHttpServletRequest
import org.springframework.mock.web.MockHttpServletResponse
import org.springframework.web.cors.CorsConfiguration
import org.springframework.web.cors.UrlBasedCorsConfigurationSource
import org.springframework.web.servlet.HandlerExceptionResolver
import org.springframework.web.servlet.ModelAndView
import tech.zhenbei.unilibs.rest.problem.ProblemException
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.resp.TenantResp
import net.uiam.core.service.system.ITenantResolverService
import net.uiam.core.service.user.ISpaceService

/**
 * TenantResolverFilter CORS 收口测试（2026-10-03 P0 安全加固）。
 *
 * 修复前过滤器对所有响应硬编码 `Access-Control-Allow-Origin: *` + `Allow-Credentials: true`
 * （fetch 规范下的非法组合，等价任意站点可携带凭据跨域读响应），覆盖了
 * SecurityConfig 中基于白名单的 CorsProperties 方案。
 *
 * 修复后过滤器只在**自己直写的错误响应**上，按共享 corsConfigurationSource 的白名单
 * 回显 origin；业务响应的 CORS 一律交还 Spring Security 的 CorsFilter。
 *
 * 错误契约（R8）：此前三处手写 `{error, message}` 响应体（missing_tenant / invalid_tenant /
 * system_tenant_not_found）。现在交给 MVC 异常解析器（真实应用里即统一错误出口），状态码不变：
 * 无法识别 / 格式非法 → 400 `invalid_parameter`，租户不存在或已禁用 → 401 `tenant_context_required`，
 * 系统租户缺失 → 500 `system_error`。过滤器直写的错误响应上仍按白名单回显 CORS 头。
 *
 * 上下文清理与豁免面守卫见同文件 [TenantResolverFilterContextTest]（authn-flow 合入）。
 */
class TenantResolverFilterTest {

    private val tenantResolverService: ITenantResolverService = mock(ITenantResolverService::class.java)
    private val spaceService: ISpaceService = mock(ISpaceService::class.java)
    private val chain: FilterChain = mock(FilterChain::class.java)
    private val resolver = mock(HandlerExceptionResolver::class.java)

    private val tenantUuid = "01971d83-86fa-72d7-84e2-111111111111"

    /** 构造带/不带 CORS 白名单的过滤器；allowedOrigins 为空 = cors.enabled=false 的拒绝形态 */
    private fun filterWithCors(vararg allowedOrigins: String): TenantResolverFilter =
        filterWithCors(allowedOrigins.toList(), null)

    private fun filterWithCors(allowedOrigins: List<String>, resolvers: ObjectProvider<HandlerExceptionResolver>?): TenantResolverFilter {
        val source = UrlBasedCorsConfigurationSource()
        if (allowedOrigins.isNotEmpty()) {
            val config = CorsConfiguration()
            allowedOrigins.toList().forEach(config::addAllowedOrigin)
            listOf("GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS").forEach(config::addAllowedMethod)
            config.addAllowedHeader("*")
            config.setAllowCredentials(true)
            source.registerCorsConfiguration("/**", config)
        }
        return TenantResolverFilter(tenantResolverService, spaceService, source, resolvers)
    }

    @Suppress("UNCHECKED_CAST")
    private fun resolvers(): ObjectProvider<HandlerExceptionResolver> {
        val provider = mock(ObjectProvider::class.java) as ObjectProvider<HandlerExceptionResolver>
        `when`(provider.ifAvailable).thenReturn(resolver)
        `when`(resolver.resolveException(any(), any(), isNull(), any())).thenReturn(ModelAndView())
        return provider
    }

    private fun acmeTenant(): TenantResp = TenantResp().apply {
        id = tenantUuid
        internalId = 42L
        code = "acme"
    }

    private fun tenantRequest(): MockHttpServletRequest = request("/v1/announcements").apply {
        addHeader("X-Tenant-Id", tenantUuid)
    }

    private fun request(path: String, origin: String? = null): MockHttpServletRequest {
        val req = MockHttpServletRequest("GET", path)
        origin?.let { req.addHeader("Origin", it) }
        return req
    }

    /** /v1/announcements 不在 EXCLUDE_PATHS、也不走 /sysv1 系统租户分支，且无租户标识 → 400 missing_tenant */
    @Test
    fun `error response echoes allowed origin instead of wildcard`() {
        val response = MockHttpServletResponse()

        filterWithCors("http://localhost:3000")
            .doFilter(request("/v1/announcements", "http://localhost:3000"), response, chain)

        assertEquals(400, response.status)
        assertEquals("http://localhost:3000", response.getHeader("Access-Control-Allow-Origin"))
        assertEquals("true", response.getHeader("Access-Control-Allow-Credentials"))
    }

    @Test
    fun `error response omits cors headers for disallowed origin`() {
        val response = MockHttpServletResponse()

        filterWithCors("http://localhost:3000")
            .doFilter(request("/v1/announcements", "http://evil.example"), response, chain)

        assertEquals(400, response.status)
        assertNull(response.getHeader("Access-Control-Allow-Origin"))
        assertNull(response.getHeader("Access-Control-Allow-Credentials"))
    }

    @Test
    fun `error response omits cors headers when cors source has no registration`() {
        val response = MockHttpServletResponse()

        filterWithCors().doFilter(request("/v1/announcements"), response, chain)

        assertEquals(400, response.status)
        assertNull(response.getHeader("Access-Control-Allow-Origin"))
    }

    @Test
    fun `error response without origin header stays clean`() {
        val response = MockHttpServletResponse()

        filterWithCors("http://localhost:3000").doFilter(request("/v1/announcements"), response, chain)

        assertEquals(400, response.status)
        assertNull(response.getHeader("Access-Control-Allow-Origin"))
    }

    @Test
    fun `resolved tenant request passes through without wildcard cors stamp`() {
        val tenant = TenantResp().apply {
            id = tenantUuid
            internalId = 42L
            code = "acme"
        }
        `when`(tenantResolverService.getTenantByUuid(tenantUuid)).thenReturn(tenant)
        `when`(tenantResolverService.validateTenant(42L)).thenReturn(true)
        `when`(tenantResolverService.getTenantById(42L)).thenReturn(tenant)
        val response = MockHttpServletResponse()

        val req = request("/v1/announcements")
        req.addHeader("X-Tenant-Id", tenantUuid)
        filterWithCors("http://localhost:3000").doFilter(req, response, chain)

        verify(chain).doFilter(req, response)
        assertNull(response.getHeader("Access-Control-Allow-Origin"))
    }

    @Test
    fun `disabled tenant still short-circuits with 401`() {
        val tenant = TenantResp().apply {
            id = tenantUuid
            internalId = 42L
            code = "acme"
        }
        `when`(tenantResolverService.getTenantByUuid(tenantUuid)).thenReturn(tenant)
        `when`(tenantResolverService.validateTenant(42L)).thenReturn(false)
        val response = MockHttpServletResponse()

        val req = request("/v1/announcements")
        req.addHeader("X-Tenant-Id", tenantUuid)
        filterWithCors("http://localhost:3000").doFilter(req, response, chain)

        assertEquals(401, response.status)
        verify(chain, never()).doFilter(req, response)
    }

    @Test
    fun `unresolvable tenant leaves as invalid_parameter through the unified exit with cors headers`() {
        val response = MockHttpServletResponse()

        filterWithCors(listOf("http://localhost:3000"), resolvers())
            .doFilter(request("/v1/announcements", "http://localhost:3000"), response, chain)

        assertEquals("invalid_parameter", delegatedProblem().code)
        assertEquals("http://localhost:3000", response.getHeader("Access-Control-Allow-Origin"))
        verify(chain, never()).doFilter(any(), any())
    }

    @Test
    fun `invalid or disabled tenant leaves as tenant_context_required`() {
        `when`(tenantResolverService.getTenantByUuid(tenantUuid)).thenReturn(acmeTenant())
        `when`(tenantResolverService.validateTenant(42L)).thenReturn(false)
        val response = MockHttpServletResponse()

        filterWithCors(emptyList(), resolvers()).doFilter(tenantRequest(), response, chain)

        assertEquals("tenant_context_required", delegatedProblem().code)
        verify(chain, never()).doFilter(any(), any())
    }

    @Test
    fun `missing system tenant leaves as system_error`() {
        `when`(tenantResolverService.getTenantByCode("system")).thenReturn(null)
        val response = MockHttpServletResponse()

        filterWithCors(emptyList(), resolvers()).doFilter(request("/sysv1/audit-logs"), response, chain)

        assertEquals("system_error", delegatedProblem().code)
        verify(chain, never()).doFilter(any(), any())
    }

    private fun delegatedProblem(): ProblemException {
        val captured = ArgumentCaptor.forClass(Exception::class.java)
        verify(resolver).resolveException(any(), any(), isNull(), captured.capture())
        return captured.value as ProblemException
    }
}

/**
 * TenantResolverFilter 上下文清理/豁免面测试（authn-flow task-15 修复轮 1 RC-1，
 * 随 feat/authn-flow-engine 合入；2026-11-18 与 CORS 套拆分两类）。
 *
 * 根因回归防线：主路径 finally 此前只 `RequestContext.clearSpace()`、不清理租户上下文，
 * 匿名请求（/v1/authn/flow-instances 等 flow 面）复用 worker 线程时继承前请求租户
 * → TENANT_SCOPED 的 authn_flow_* 表对系统种子（tenant_id=0）不可见 → 引擎误判
 * 「绑定不存在」。修复后 finally 必须 `RequestContext.clear()`（SpaceContextFilter
 * 的清理保留为双保险）。
 *
 * 豁免面显式化守卫：/v1/authn 路径此前仅靠 /v1/auth 前缀的误匹配豁免，
 * 现以显式条目声明（行为语义不变）。shouldNotFilter 为 protected，豁免断言以
 * 「链是否被放行」的可达口径表达。
 */
class TenantResolverFilterContextTest {

    private val tenantResolverService = mock(ITenantResolverService::class.java)
    private val spaceService = mock(ISpaceService::class.java)
    private val filter = TenantResolverFilter(tenantResolverService, spaceService, UrlBasedCorsConfigurationSource())

    private fun tenant(internalId: Long, code: String): TenantResp =
        TenantResp(id = "tenant-uuid-$internalId", internalId = internalId, code = code, name = code)

    @Test
    fun `tenant context is cleared after request completes (RC-1 thread leak fix)`() {
        `when`(tenantResolverService.getTenantByCode("walk")).thenReturn(tenant(42L, "walk"))
        `when`(tenantResolverService.validateTenant(42L)).thenReturn(true)
        `when`(tenantResolverService.getTenantById(42L)).thenReturn(tenant(42L, "walk"))

        val request = MockHttpServletRequest("GET", "/v1/some-tenant-scoped-resource")
        request.addHeader("X-Tenant-Code", "walk")
        val response = MockHttpServletResponse()

        filter.doFilter(request, response, FilterChain { _, _ -> })

        assertNull(RequestContext.getTenantId(), "请求处理完成后租户上下文必须清理（防线程池串号污染匿名 flow 面）")
        assertNull(RequestContext.getSpaceId())
    }

    @Test
    fun `tenant context is set during request and resolves by header code`() {
        `when`(tenantResolverService.getTenantByCode("walk")).thenReturn(tenant(42L, "walk"))
        `when`(tenantResolverService.validateTenant(42L)).thenReturn(true)
        `when`(tenantResolverService.getTenantById(42L)).thenReturn(tenant(42L, "walk"))

        val request = MockHttpServletRequest("GET", "/v1/some-tenant-scoped-resource")
        request.addHeader("X-Tenant-Code", "walk")
        val response = MockHttpServletResponse()

        // 链内观测：处理期间上下文在位（清理只发生在 finally）
        var seenDuringChain: Long? = -1L
        filter.doFilter(request, response, FilterChain { _, _ ->
            seenDuringChain = RequestContext.getTenantId()
        })

        assertEquals(42L, seenDuringChain, "处理期间租户上下文必须在位")
        assertNull(RequestContext.getTenantId())
    }

    @Test
    fun `authn endpoints are exempted from tenant resolution explicitly`() {
        // /v1/authn 路径曾仅靠 /v1/auth 前缀的误匹配豁免——现以显式条目声明（语义不变）。
        // shouldNotFilter 为 protected，改用可达口径：豁免路径在无租户标识时也必须放行（不 400）
        listOf(
            "/v1/authn/flow-instances",
            "/v1/authn/flow-instances/some-token/stages/some-binding",
            "/v1/authn/qr/sessions",
            "/v1/authn/bridge/consume",
            "/v1/authn/passkey/assertion/options",
        ).forEach { path ->
            var chainInvoked = false
            val request = MockHttpServletRequest("POST", path)
            filter.doFilter(request, MockHttpServletResponse(), FilterChain { _, _ -> chainInvoked = true })
            assertTrue(chainInvoked, "$path 必须豁免租户解析（flow 执行面匿名可达，无租户标识也不得 400）")
        }
    }

    @Test
    fun `non exempted path without tenant identifier is rejected`() {
        // 反向口径：非豁免路径无租户标识仍走 missing_tenant 400（链不放行）
        var chainInvoked = false
        val request = MockHttpServletRequest("GET", "/v1/some-tenant-scoped-resource")
        filter.doFilter(request, MockHttpServletResponse(), FilterChain { _, _ -> chainInvoked = true })
        assertTrue(!chainInvoked, "非豁免路径缺租户标识必须拦截")
    }

    @Test
    fun `invite endpoint is exempted from tenant resolution`() {
        var chainInvoked = false
        val request = MockHttpServletRequest("POST", "/v1/invite/abc")
        filter.doFilter(request, MockHttpServletResponse(), FilterChain { _, _ -> chainInvoked = true })
        assertTrue(chainInvoked, "/v1/invite/abc 必须豁免租户解析（无租户标识也不得 400）")
    }

    @Test
    fun `cookie tenant_id is completely ignored`() {
        val cookieTenantUuid = "01971d83-86fa-72d7-84e2-999999999999"
        `when`(tenantResolverService.getTenantByUuid(cookieTenantUuid)).thenReturn(
            TenantResp(id = cookieTenantUuid, internalId = 99L, code = "cookie-tenant", name = "Cookie Tenant")
        )
        `when`(tenantResolverService.validateTenant(99L)).thenReturn(true)
        `when`(tenantResolverService.getTenantById(99L)).thenReturn(
            TenantResp(id = cookieTenantUuid, internalId = 99L, code = "cookie-tenant", name = "Cookie Tenant")
        )

        var chainInvoked = false
        val request = MockHttpServletRequest("GET", "/v1/some-tenant-scoped-resource").apply {
            setCookies(jakarta.servlet.http.Cookie("tenant_id", cookieTenantUuid))
        }
        val response = MockHttpServletResponse()
        filter.doFilter(request, response, FilterChain { _, _ -> chainInvoked = true })

        assertTrue(!chainInvoked, "仅携带 Cookie tenant_id 时不得解析为租户，应拒绝请求")
        assertEquals(400, response.status)
        verify(tenantResolverService, never()).getTenantByUuid(cookieTenantUuid)
    }
}
