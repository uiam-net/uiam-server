package net.uiam.connector.core.security

import jakarta.servlet.FilterChain
import jakarta.servlet.http.HttpServletRequest
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.Mockito.`when`
import org.mockito.Mockito.any
import org.mockito.Mockito.isNull
import org.mockito.Mockito.mock
import org.mockito.Mockito.verify
import org.mockito.Mockito.verifyNoInteractions
import org.springframework.beans.factory.ObjectProvider
import org.springframework.data.redis.core.RedisTemplate
import org.springframework.data.redis.core.ValueOperations
import org.springframework.http.HttpHeaders
import org.springframework.mock.web.MockHttpServletRequest
import org.springframework.mock.web.MockHttpServletResponse
import org.springframework.web.servlet.HandlerExceptionResolver
import org.springframework.web.servlet.ModelAndView
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * 社交登录连接器限流的出口（R19）。
 *
 * 此前超限直接手写已退役的 `{code:429, msg, timestamp}` 响应体。现在交给 MVC 异常解析器
 * （真实应用里即统一错误出口）：429 problem+json，码 `rate_limit_exceeded`，并带 `Retry-After`。
 * 解析器缺席时只写状态码。
 */
class ConnectorRateLimitFilterTest {

    @Suppress("UNCHECKED_CAST")
    private val redisTemplate = mock(RedisTemplate::class.java) as RedisTemplate<String, Any>

    @Suppress("UNCHECKED_CAST")
    private val valueOperations = mock(ValueOperations::class.java) as ValueOperations<String, Any>

    private val resolver = mock(HandlerExceptionResolver::class.java)
    private val response = MockHttpServletResponse()
    private var chainReached = false
    private val chain = FilterChain { _, _ -> chainReached = true }

    @BeforeEach
    fun stubRedis() {
        `when`(redisTemplate.opsForValue()).thenReturn(valueOperations)
    }

    private fun request(path: String = "/v1/connectors/google/auth-url"): HttpServletRequest =
        MockHttpServletRequest("GET", path).apply { remoteAddr = "203.0.113.9" }

    private fun filter(resolvers: ObjectProvider<HandlerExceptionResolver>?): ConnectorRateLimitFilter =
        ConnectorRateLimitFilter(redisTemplate, RateLimitProperties(enabled = true), resolvers)

    @Suppress("UNCHECKED_CAST")
    private fun resolvers(): ObjectProvider<HandlerExceptionResolver> {
        val provider = mock(ObjectProvider::class.java) as ObjectProvider<HandlerExceptionResolver>
        `when`(provider.ifAvailable).thenReturn(resolver)
        `when`(resolver.resolveException(any(), any(), isNull(), any())).thenReturn(ModelAndView())
        return provider
    }

    private fun counts(vararg values: Long) {
        var index = 0
        `when`(valueOperations.increment(any())).thenAnswer { values[index++] }
    }

    private fun run(filter: ConnectorRateLimitFilter, path: String = "/v1/connectors/google/auth-url"): Boolean {
        chainReached = false
        // OncePerRequestFilter 对同一请求对象只跑一次，每个用例换新请求
        filter.doFilter(request(path), response, chain)
        return chainReached
    }

    private fun delegated(): ProblemException {
        val captured = ArgumentCaptor.forClass(Exception::class.java)
        verify(resolver).resolveException(any(), any(), isNull(), captured.capture())
        return captured.value as ProblemException
    }

    @Test
    fun `over the per minute limit leaves as rate_limit_exceeded with Retry-After`() {
        counts(31)

        assertFalse(run(filter(resolvers())))

        assertEquals("rate_limit_exceeded", delegated().code)
        assertEquals("60", response.getHeader(HttpHeaders.RETRY_AFTER))
    }

    @Test
    fun `over the per hour limit leaves as rate_limit_exceeded`() {
        // 第 1 次 increment = 分钟窗口，第 2 次 = 小时窗口
        counts(1, 501)

        assertFalse(run(filter(resolvers())))

        assertEquals("rate_limit_exceeded", delegated().code)
        assertEquals("3600", response.getHeader(HttpHeaders.RETRY_AFTER))
    }

    @Test
    fun `within the limit continues down the chain`() {
        counts(1, 1)

        assertTrue(run(filter(resolvers())))

        verifyNoInteractions(resolver)
    }

    @Test
    fun `without a resolver only 429 is written`() {
        counts(31)

        assertFalse(run(filter(null)))

        assertTrue(response.contentAsString.isEmpty())
        assertEquals(429, response.status)
    }

    @Test
    fun `paths outside the connector prefix are not rate limited`() {
        val untouched = ConnectorRateLimitFilter(redisTemplate, RateLimitProperties(enabled = true), resolvers())

        assertTrue(run(untouched, path = "/v1/login"))

        verifyNoInteractions(redisTemplate, resolver)
    }
}
