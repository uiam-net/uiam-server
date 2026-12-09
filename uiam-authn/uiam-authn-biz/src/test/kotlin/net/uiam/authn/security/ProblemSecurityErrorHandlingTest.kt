package net.uiam.authn.security

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.Mockito.`when`
import org.mockito.Mockito.any
import org.mockito.Mockito.eq
import org.mockito.Mockito.isNull
import org.mockito.Mockito.mock
import org.mockito.Mockito.verify
import org.springframework.beans.factory.ObjectProvider
import org.springframework.http.HttpHeaders
import org.springframework.mock.web.MockHttpServletRequest
import org.springframework.mock.web.MockHttpServletResponse
import org.springframework.security.access.AccessDeniedException
import org.springframework.security.authentication.InsufficientAuthenticationException
import org.springframework.web.servlet.HandlerExceptionResolver
import org.springframework.web.servlet.ModelAndView
import tech.zhenbei.unilibs.rest.problem.ProblemCodes
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * 默认安全链的拒绝出口（R12b）。
 *
 * Spring Security 自带的出口只写状态码，响应体为空，调用方拿不到统一的业务码。
 * 换成委托 MVC 异常解析器后：
 * - 未登录 → `unauthorized` 交给出入口（仍保留 RFC 6750 的 `WWW-Authenticate: Bearer` 质询）；
 * - 已登录但无权限 → `AccessDeniedException` 原样交给出出口（由桥接 advice 出 `forbidden`）；
 * - 解析器缺席 / 未接管 / 自身出错 → 只写状态码，与替换前一致。
 */
class ProblemSecurityErrorHandlingTest {

    private val resolver = mock(HandlerExceptionResolver::class.java)
    private val request = MockHttpServletRequest("GET", "/v1/connectors/identities")
    private val response = MockHttpServletResponse()

    @Suppress("UNCHECKED_CAST")
    private fun resolvers(available: Boolean = true): ObjectProvider<HandlerExceptionResolver> {
        val provider = mock(ObjectProvider::class.java) as ObjectProvider<HandlerExceptionResolver>
        `when`(provider.ifAvailable).thenReturn(if (available) resolver else null)
        return provider
    }

    private fun resolverTakesOver() {
        `when`(resolver.resolveException(any(), any(), isNull(), any())).thenReturn(ModelAndView())
    }

    private fun delegatedException(): Exception {
        val captured = ArgumentCaptor.forClass(Exception::class.java)
        verify(resolver).resolveException(eq(request), eq(response), isNull(), captured.capture())
        return captured.value
    }

    @Test
    fun `unauthenticated request keeps the Bearer challenge and delegates unauthorized`() {
        resolverTakesOver()

        ProblemAuthenticationEntryPoint(resolvers())
            .commence(request, response, InsufficientAuthenticationException("Full authentication is required"))

        assertEquals("Bearer", response.getHeader(HttpHeaders.WWW_AUTHENTICATE))
        assertEquals(ProblemCodes.UNAUTHORIZED, (delegatedException() as ProblemException).code)
    }

    @Test
    fun `unauthenticated request without resolver falls back to bare 401`() {
        ProblemAuthenticationEntryPoint(resolvers(available = false))
            .commence(request, response, InsufficientAuthenticationException("Full authentication is required"))

        assertEquals(401, response.status)
        assertEquals("Bearer", response.getHeader(HttpHeaders.WWW_AUTHENTICATE))
    }

    @Test
    fun `unauthenticated request when resolver does not take over falls back to bare 401`() {
        `when`(resolver.resolveException(any(), any(), isNull(), any())).thenReturn(null)

        ProblemAuthenticationEntryPoint(resolvers())
            .commence(request, response, InsufficientAuthenticationException("Full authentication is required"))

        assertEquals(401, response.status)
    }

    @Test
    fun `access denied hands the original exception to the resolver`() {
        resolverTakesOver()
        val denied = AccessDeniedException("不允许访问")

        ProblemAccessDeniedHandler(resolvers()).handle(request, response, denied)

        assertSame(denied, delegatedException())
    }

    @Test
    fun `access denied without resolver falls back to bare 403`() {
        ProblemAccessDeniedHandler(resolvers(available = false))
            .handle(request, response, AccessDeniedException("不允许访问"))

        assertEquals(403, response.status)
    }

    @Test
    fun `access denied when resolver does not take over falls back to bare 403`() {
        `when`(resolver.resolveException(any(), any(), isNull(), any())).thenReturn(null)

        ProblemAccessDeniedHandler(resolvers()).handle(request, response, AccessDeniedException("不允许访问"))

        assertEquals(403, response.status)
    }
}
