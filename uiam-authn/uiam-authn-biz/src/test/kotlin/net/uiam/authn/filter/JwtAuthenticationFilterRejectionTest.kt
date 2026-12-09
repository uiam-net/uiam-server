package net.uiam.authn.filter

import jakarta.servlet.FilterChain
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.Mockito.`when`
import org.mockito.Mockito.any
import org.mockito.Mockito.eq
import org.mockito.Mockito.isNull
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.springframework.beans.factory.ObjectProvider
import org.springframework.core.convert.converter.Converter
import org.springframework.http.HttpHeaders
import org.springframework.mock.web.MockHttpServletRequest
import org.springframework.mock.web.MockHttpServletResponse
import org.springframework.security.authentication.AuthenticationServiceException
import org.springframework.security.core.GrantedAuthority
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.jwt.JwtDecoder
import org.springframework.security.oauth2.jwt.JwtException
import org.springframework.web.servlet.HandlerExceptionResolver
import org.springframework.web.servlet.ModelAndView
import net.uiam.authn.service.ITokenBlacklistService
import net.uiam.core.service.security.MembershipSuspendedException
import net.uiam.core.service.security.TenantSuspendedException
import net.uiam.protocol.oidc.service.IActiveTokenService
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * JWT 无效 / 已撤销的出口（R12b）。
 *
 * 此前两处都在过滤器里手写 RFC 6750 的 `{error, error_description}` 响应体——与本系统
 * problem+json 契约不是一个形状，调用方拿不到业务码；`error_description` 还由解码器消息
 * 直接字符串拼接，令牌里带引号即可拼出坏 JSON。现在改为交给 MVC 异常解析器
 * （真实应用里即统一错误出口），码分别为 `token_invalid` / `token_revoked`；
 * `WWW-Authenticate: Bearer error="invalid_token"` 质询头保留（RFC 6750）。
 * 解析器缺席时只写状态码和质询头。
 */
class JwtAuthenticationFilterRejectionTest {

    private val jwtDecoder = mock(JwtDecoder::class.java)
    private val activeTokenService = mock(IActiveTokenService::class.java)
    private val tokenBlacklistService = mock(ITokenBlacklistService::class.java)

    @Suppress("UNCHECKED_CAST")
    private val authoritiesConverter =
        mock(Converter::class.java) as Converter<Jwt, Collection<GrantedAuthority>>

    private val resolver = mock(HandlerExceptionResolver::class.java)
    private val request = MockHttpServletRequest("GET", "/v1/me/profile").apply {
        addHeader(HttpHeaders.AUTHORIZATION, "Bearer t")
    }
    private val response = MockHttpServletResponse()

    /** 链尾探针：请求被放行时置位 */
    private var chainReached = false
    private val chain = FilterChain { _, _ -> chainReached = true }

    @Suppress("UNCHECKED_CAST")
    private fun resolvers(): ObjectProvider<HandlerExceptionResolver> {
        val provider = mock(ObjectProvider::class.java) as ObjectProvider<HandlerExceptionResolver>
        `when`(provider.ifAvailable).thenReturn(resolver)
        `when`(resolver.resolveException(any(), any(), isNull(), any())).thenReturn(ModelAndView())
        return provider
    }

    private fun run(filter: JwtAuthenticationFilter) {
        chainReached = false
        filter.doFilter(request, response, chain)
    }

    private fun delegated(): ProblemException {
        val captured = ArgumentCaptor.forClass(Exception::class.java)
        verify(resolver).resolveException(eq(request), eq(response), isNull(), captured.capture())
        return captured.value as ProblemException
    }

    @Test
    fun `revoked token leaves as token_revoked through the unified exit`() {
        val jwt = Jwt.withTokenValue("t").header("alg", "none").subject("u-1").claim("jti", "jti-1").build()
        `when`(jwtDecoder.decode("t")).thenReturn(jwt)
        `when`(tokenBlacklistService.isBlacklisted("jti-1")).thenReturn(true)

        run(JwtAuthenticationFilter(jwtDecoder, activeTokenService, tokenBlacklistService, authoritiesConverter, resolvers()))

        assertEquals("token_revoked", delegated().code)
        assertEquals("""Bearer error="invalid_token"""", response.getHeader(HttpHeaders.WWW_AUTHENTICATE))
        assertFalse(chainReached)
    }

    @Test
    fun `undecodable token leaves as token_invalid with a neutral detail`() {
        `when`(jwtDecoder.decode("t")).thenThrow(JwtException("""Signed JWT rejected: "alg" is none"""))

        run(JwtAuthenticationFilter(jwtDecoder, activeTokenService, tokenBlacklistService, authoritiesConverter, resolvers()))

        val problem = delegated()
        assertEquals("token_invalid", problem.code)
        // 解码器消息可能带攻击者可控的头部内容与密钥配置细节：只进日志，不出网
        assertEquals("令牌无效或已过期", problem.detail)
        assertEquals("""Bearer error="invalid_token"""", response.getHeader(HttpHeaders.WWW_AUTHENTICATE))
        assertFalse(chainReached)
    }

    @Test
    fun `without a resolver only the status and challenge are written`() {
        `when`(jwtDecoder.decode("t")).thenThrow(JwtException("""bad "token""""))

        run(JwtAuthenticationFilter(jwtDecoder, activeTokenService, tokenBlacklistService, authoritiesConverter))

        assertTrue(response.contentAsString.isEmpty())
        assertEquals(401, response.status)
        assertEquals("""Bearer error="invalid_token"""", response.getHeader(HttpHeaders.WWW_AUTHENTICATE))
    }

    /**
     * 授权转换器对停用/过期租户、禁用/离职成员的存量 token 抛 [AuthenticationServiceException]
     * （062 / 018：一律 401 断流）。它既不是 JwtException 也不是 OAuth2AuthenticationException，
     * 此前被原样上抛逃出过滤器链——没有 advice 能接，调用方拿到的是 500 而不是约定的 401。
     */
    @Test
    fun `suspended tenant surfaces as 401 account_disabled instead of escaping as a server error`() {
        val jwt = Jwt.withTokenValue("t").header("alg", "none").subject("u-1").claim("jti", "jti-1").build()
        `when`(jwtDecoder.decode("t")).thenReturn(jwt)
        `when`(authoritiesConverter.convert(jwt)).thenThrow(
            AuthenticationServiceException("Tenant is suspended or expired", TenantSuspendedException(3)),
        )

        run(JwtAuthenticationFilter(jwtDecoder, activeTokenService, tokenBlacklistService, authoritiesConverter, resolvers()))

        val problem = delegated()
        assertEquals("account_disabled", problem.code)
        assertEquals("租户已停用或过期", problem.detail)
        assertEquals("""Bearer error="invalid_token"""", response.getHeader(HttpHeaders.WWW_AUTHENTICATE))
        assertFalse(chainReached)
    }

    @Test
    fun `suspended membership surfaces as 401 account_disabled`() {
        val jwt = Jwt.withTokenValue("t").header("alg", "none").subject("u-1").claim("jti", "jti-1").build()
        `when`(jwtDecoder.decode("t")).thenReturn(jwt)
        `when`(authoritiesConverter.convert(jwt)).thenThrow(
            AuthenticationServiceException("Membership is suspended or removed", MembershipSuspendedException(9)),
        )

        run(JwtAuthenticationFilter(jwtDecoder, activeTokenService, tokenBlacklistService, authoritiesConverter, resolvers()))

        val problem = delegated()
        assertEquals("account_disabled", problem.code)
        assertEquals("成员已被禁用或离职", problem.detail)
        assertFalse(chainReached)
    }

    @Test
    fun `other authentication service failure surfaces as 401 authentication_failed`() {
        val jwt = Jwt.withTokenValue("t").header("alg", "none").subject("u-1").claim("jti", "jti-1").build()
        `when`(jwtDecoder.decode("t")).thenReturn(jwt)
        `when`(authoritiesConverter.convert(jwt)).thenThrow(AuthenticationServiceException("boom"))

        run(JwtAuthenticationFilter(jwtDecoder, activeTokenService, tokenBlacklistService, authoritiesConverter, resolvers()))

        val problem = delegated()
        assertEquals("authentication_failed", problem.code)
        assertEquals("认证失败", problem.detail)
        assertFalse(chainReached)
    }

    @Test
    fun `valid token still continues down the chain`() {
        val jwt = Jwt.withTokenValue("t").header("alg", "none").subject("u-1").claim("jti", "jti-1").build()
        `when`(jwtDecoder.decode("t")).thenReturn(jwt)
        `when`(authoritiesConverter.convert(jwt)).thenReturn(emptyList<GrantedAuthority>())

        run(JwtAuthenticationFilter(jwtDecoder, activeTokenService, tokenBlacklistService, authoritiesConverter, resolvers()))

        assertTrue(chainReached)
        verify(resolver, never()).resolveException(any(), any(), any(), any())
    }
}
