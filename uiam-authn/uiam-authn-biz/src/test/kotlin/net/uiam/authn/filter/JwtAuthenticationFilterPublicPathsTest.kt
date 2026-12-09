package net.uiam.authn.filter

import jakarta.servlet.FilterChain
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertInstanceOf
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.Mockito.`when`
import org.mockito.Mockito.mock
import org.springframework.core.convert.converter.Converter
import org.springframework.mock.web.MockHttpServletRequest
import org.springframework.mock.web.MockHttpServletResponse
import org.springframework.security.core.Authentication
import org.springframework.security.core.GrantedAuthority
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.jwt.JwtDecoder
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken
import net.uiam.authn.service.ITokenBlacklistService
import net.uiam.protocol.oidc.service.IActiveTokenService

/**
 * [JwtAuthenticationFilter] 公开路径白名单的边界：社交登录链路不解析 JWT（登录页无 JWT），
 * 但绑定 / 解绑 / 列举社交身份三端点必须解析——[net.uiam.connector.core.controller.ConnectorController]
 * 的归属校验依赖 JWT 的 `identity_uuid` claim，路径一旦被误列入白名单，带 token 的请求也会以"未登录"落败（R16）。
 *
 * 安全链层的匿名放行测试无法区分这条正则是否被回退（匿名请求无论如何都被链规则拒绝），
 * 故在此直接断言过滤器是否建立了认证上下文。
 */
class JwtAuthenticationFilterPublicPathsTest {

    private val jwt = Jwt.withTokenValue("token").header("alg", "none")
        .subject("alice").claim("identity_uuid", "identity-self").build()

    private val noAuthorities = Converter<Jwt, Collection<GrantedAuthority>> { emptyList() }

    private val filter = JwtAuthenticationFilter(
        jwtDecoder = mock(JwtDecoder::class.java).also { `when`(it.decode("token")).thenReturn(jwt) },
        activeTokenService = mock(IActiveTokenService::class.java),
        tokenBlacklistService = mock(ITokenBlacklistService::class.java),
        jwtAuthenticationConverter = noAuthorities
    )

    @BeforeEach
    fun clearContext() {
        SecurityContextHolder.clearContext()
    }

    @AfterEach
    fun cleanup() {
        SecurityContextHolder.clearContext()
    }

    /** 带有效 Bearer 走一遍过滤器，返回链内看到的认证对象（null = 被当作公开路径跳过解析） */
    private fun authenticationSeenByChain(method: String, path: String): Authentication? {
        val request = MockHttpServletRequest(method, path).apply { addHeader("Authorization", "Bearer token") }
        var seen: Authentication? = null
        filter.doFilter(request, MockHttpServletResponse(), FilterChain { _, _ -> seen = SecurityContextHolder.getContext().authentication })
        return seen
    }

    private fun assertJwtIsParsed(method: String, path: String) {
        val token = assertInstanceOf(JwtAuthenticationToken::class.java, authenticationSeenByChain(method, path)) {
            "$method $path 不得跳过 JWT 解析"
        }
        assertEquals(jwt, token.token)
    }

    @Test
    fun `社交绑定三端点解析 JWT`() {
        assertJwtIsParsed("POST", "/v1/connectors/google/bind")
        assertJwtIsParsed("DELETE", "/v1/connectors/google/bind")
        assertJwtIsParsed("GET", "/v1/connectors/identities")
    }

    @Test
    fun `社交登录链路保持公开 - 即使带了 token 也不解析`() {
        assertNull(authenticationSeenByChain("POST", "/v1/connectors/google/callback"))
        assertNull(authenticationSeenByChain("POST", "/v1/connectors/google/login"))
        assertNull(authenticationSeenByChain("GET", "/v1/connectors/google/auth-url"))
        assertNull(authenticationSeenByChain("GET", "/v1/connectors/google/redirect-callback"))
        assertNull(authenticationSeenByChain("POST", "/v1/connectors/weoa/events/space-uuid"))
    }

    @Test
    fun `坏 token 在登录链路上被忽略 - 在绑定端点上返回 401`() {
        val decoder = mock(JwtDecoder::class.java).also {
            `when`(it.decode("bad")).thenThrow(org.springframework.security.oauth2.jwt.BadJwtException("bad"))
        }
        val strict = JwtAuthenticationFilter(
            decoder, mock(IActiveTokenService::class.java), mock(ITokenBlacklistService::class.java), noAuthorities
        )
        fun statusOf(path: String): Int {
            val response = MockHttpServletResponse()
            val request = MockHttpServletRequest("POST", path).apply { addHeader("Authorization", "Bearer bad") }
            strict.doFilter(request, response, FilterChain { _, _ -> })
            return response.status
        }

        assertEquals(200, statusOf("/v1/connectors/google/callback"))
        assertEquals(401, statusOf("/v1/connectors/google/bind"))
    }
}
