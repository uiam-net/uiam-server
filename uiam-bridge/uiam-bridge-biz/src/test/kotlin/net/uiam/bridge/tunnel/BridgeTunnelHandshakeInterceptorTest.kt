package net.uiam.bridge.tunnel

import jakarta.servlet.http.HttpServletResponse
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.ArgumentMatchers.any
import org.mockito.ArgumentMatchers.eq
import org.mockito.Mockito.mock
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.mockito.kotlin.anyOrNull
import org.mockito.kotlin.argumentCaptor
import org.springframework.beans.factory.ObjectProvider
import org.springframework.http.server.ServletServerHttpRequest
import org.springframework.http.server.ServletServerHttpResponse
import org.springframework.mock.web.MockHttpServletRequest
import org.springframework.mock.web.MockHttpServletResponse
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.web.servlet.HandlerExceptionResolver
import org.springframework.web.servlet.HandlerMapping
import org.springframework.web.servlet.ModelAndView
import org.springframework.web.socket.handler.TextWebSocketHandler
import net.uiam.bridge.security.BridgeSourceGuard
import net.uiam.core.domain.entity.IdentitySourceEntity
import net.uiam.core.repository.IdentitySourceRepository
import tech.zhenbei.unilibs.rest.problem.ProblemCodes
import tech.zhenbei.unilibs.rest.problem.ProblemException
import kotlin.test.AfterTest

/**
 * BridgeTunnelHandshakeInterceptor 单测（mock HandlerExceptionResolver）：
 *
 * - 绑定 token 放行，并把源内部 id 存入握手 attributes（handler 免再查库）；
 * - 已认证但源不匹配 → ProblemException(bridge_source_forbidden) 交给
 *   HandlerExceptionResolver 出 problem+json，握手拒绝（false）；
 * - 匿名请求 / path 变量缺失 → ProblemCodes.UNAUTHORIZED 的 401 problem，握手拒绝。
 *
 * @author UIAM Team
 */
class BridgeTunnelHandshakeInterceptorTest {

    private val guard = mock(BridgeSourceGuard::class.java)

    @Suppress("UNCHECKED_CAST")
    private val resolvers = mock(ObjectProvider::class.java) as ObjectProvider<HandlerExceptionResolver>
    private val resolver = mock(HandlerExceptionResolver::class.java)

    private val servletRequest = MockHttpServletRequest()
    private val servletResponse = MockHttpServletResponse()

    private val interceptor = BridgeTunnelHandshakeInterceptor(guard, resolvers)

    private val attributes = mutableMapOf<String, Any>()

    init {
        `when`(resolvers.ifAvailable).thenReturn(resolver)
        `when`(resolver.resolveException(any(), any(), anyOrNull(), anyOrNull())).thenReturn(ModelAndView())
        servletRequest.setAttribute(
            HandlerMapping.URI_TEMPLATE_VARIABLES_ATTRIBUTE,
            mapOf("sourceUuid" to "src-uuid-1"),
        )
    }

    @AfterTest
    fun cleanup() {
        SecurityContextHolder.clearContext()
    }

    private fun boundSource() = IdentitySourceEntity(
        id = 1L,
        uuid = "src-uuid-1",
        tenantId = 1L,
        name = "老 ERP",
        code = "legacy-erp",
        type = IdentitySourceRepository.SOURCE_TYPE_SIDECAR,
        status = 1,
        sidecarApplicationId = 77L,
    )

    private fun handshake(): Boolean = interceptor.beforeHandshake(
        ServletServerHttpRequest(servletRequest),
        ServletServerHttpResponse(servletResponse),
        object : TextWebSocketHandler() {},
        attributes,
    )

    /** 断言 resolver 收到的异常是 problemCode 为 [code] 的 ProblemException（单一错误出口） */
    private fun assertResolvedProblem(code: String) {
        val captor = argumentCaptor<Exception>()
        verify(resolver).resolveException(eq(servletRequest), eq(servletResponse), anyOrNull(), captor.capture())
        val problem = captor.firstValue as ProblemException
        assertEquals(code, problem.code)
    }

    /** 已认证的 Sidecar M2M JWT 主体挂到 SecurityContext（绑定/不匹配用例；匿名用例保持空） */
    private fun givenAuthenticatedToken() {
        val jwt = org.springframework.security.oauth2.jwt.Jwt.withTokenValue("t").header("alg", "RS256").claim("sub", "machine").build()
        SecurityContextHolder.getContext().authentication =
            org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken(jwt, emptyList())
    }

    @Test
    fun `bound token passes`() {
        givenAuthenticatedToken()
        `when`(guard.requireBound("src-uuid-1")).thenReturn(boundSource())

        assertTrue(handshake())
        // 源内部 id 写入握手 attributes，WebSocket 会话建立后 handler 直取（免带租户上下文查库）
        assertEquals(1L, attributes[BridgeTunnelHandshakeInterceptor.ATTR_SOURCE_ID])
    }

    @Test
    fun `unbound token delegates problem json to the resolver and rejects the handshake`() {
        givenAuthenticatedToken()
        `when`(guard.requireBound("src-uuid-1"))
            .thenThrow(ProblemException("bridge_source_forbidden", "Sidecar 凭证与该身份源不匹配"))

        assertEquals(false, handshake())
        assertResolvedProblem("bridge_source_forbidden")
    }

    @Test
    fun `anonymous request is rejected with 401 problem`() {
        // SecurityContextHolder 无认证主体（/v1 实际不可匿名，守卫仍然防御性拒绝）
        assertEquals(false, handshake())
        assertResolvedProblem(ProblemCodes.UNAUTHORIZED)
        assertEquals(HttpServletResponse.SC_UNAUTHORIZED, servletResponse.status)
    }

    @Test
    fun `missing source uuid variable is rejected`() {
        servletRequest.removeAttribute(HandlerMapping.URI_TEMPLATE_VARIABLES_ATTRIBUTE)
        assertEquals(false, handshake())
        assertResolvedProblem(ProblemCodes.UNAUTHORIZED)
    }
}
