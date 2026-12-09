package net.uiam.authn.controller

import jakarta.servlet.http.HttpServletRequest
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertDoesNotThrow
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import org.mockito.Mockito.any
import org.mockito.Mockito.anyLong
import org.mockito.Mockito.anyString
import org.mockito.Mockito.eq
import org.mockito.Mockito.mock
import org.mockito.Mockito.times
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.springframework.data.redis.core.RedisTemplate
import org.springframework.data.redis.core.ValueOperations
import org.springframework.http.HttpStatus
import net.uiam.authn.domain.req.WebAuthnAssertionOptionsReq
import net.uiam.authn.domain.resp.WebAuthnLoginResp
import net.uiam.authn.service.IWebAuthnService
import net.uiam.authn.support.PasskeyRateLimiter
import net.uiam.authn.support.QrClientIpResolver
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.UiamProblemCodes
import tech.zhenbei.unilibs.rest.problem.ProblemException
import tech.zhenbei.unilibs.rest.problem.ProblemRegistry
import java.time.Duration
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit

/**
 * Passkey 匿名端点 IP 限流（终审 F-3）：
 * - assertion options 匿名 permitAll 且每次调用落一条挑战行（灌表面）——按 IP 限流；
 * - 默认 10/min/IP：达到阈值内放行、超限抛 RATE_LIMIT_EXCEEDED（HTTP 429）；
 * - 不同 IP 计数隔离（NAT 出口不互相拖累）；`<=0` 显式关闭；
 * - WebAuthnController.assertionOptions 在 startLogin 之前调用限流（超限不触达服务层）。
 *
 * 断言边界说明：与 QrLoginSessionServiceTest 同法——纯 Mockito 单测（无 Spring 上下文/
 * 真实 Redis），RedisTemplate 以内存 map 模拟（increment/expire 语义齐全）。
 */
class PasskeyAssertionRateLimitTest {

    // R6：problem 码表注册（模块单测无 Spring 装配，幂等注册保证 statusForCode 可用）
    companion object {
        init {
            UiamProblemCodes.registerAll()
        }
    }

    // ---------- 内存 Redis ----------
    private val counters = ConcurrentHashMap<String, Long>()

    private val valueOps: ValueOperations<String, String> =
        mock(ValueOperations::class.java) as ValueOperations<String, String>
    private val redisTemplate: RedisTemplate<String, String> =
        mock(RedisTemplate::class.java) as RedisTemplate<String, String>

    private val webAuthnService: IWebAuthnService = mock(IWebAuthnService::class.java)

    private fun limiter(limit: Long, trustedProxies: String = "") = PasskeyRateLimiter(
        redisTemplate = redisTemplate,
        clientIpResolver = QrClientIpResolver(trustedProxies),
        assertionRateLimitPerMinute = limit,
    )

    private fun request(remoteAddr: String, xff: String? = null): HttpServletRequest =
        mock(HttpServletRequest::class.java).apply {
            `when`(this.remoteAddr).thenReturn(remoteAddr)
            `when`(this.getHeader("X-Forwarded-For")).thenReturn(xff)
            `when`(this.getHeader("User-Agent")).thenReturn("UIAM-Hosted/1.0")
            `when`(this.serverName).thenReturn("localhost")
        }

    @Test
    fun `allows up to limit per ip per minute and expires the window`() {
        `when`(redisTemplate.opsForValue()).thenReturn(valueOps)
        `when`(valueOps.increment(anyString())).thenAnswer { inv ->
            val key = inv.getArgument<String>(0)
            val next = (counters[key] ?: 0L) + 1L
            counters[key] = next
            next
        }
        `when`(redisTemplate.expire(anyString(), any<Duration>())).thenReturn(true)

        val limit = 10L
        val guard = limiter(limit)
        repeat(limit.toInt()) {
            assertDoesNotThrow { guard.checkAssertionOptions(request("203.0.113.9")) }
        }
        // 第 11 次（阈值+1）超限
        val ex = assertThrows(ProblemException::class.java) {
            guard.checkAssertionOptions(request("203.0.113.9"))
        }
        assertEquals(429, ProblemRegistry.statusForCode(ex.code), "RATE_LIMIT_EXCEEDED 应映射 429")
        assertEquals(ErrorCodeEnum.RATE_LIMIT_EXCEEDED.problemCode, ex.code, "RATE_LIMIT_EXCEEDED 业务码")
        // 窗口首次写入时设置 1min 过期
        verify(redisTemplate).expire(eq("authn:passkey:rl:203.0.113.9"), any<Duration>())
    }

    @Test
    fun `counts are isolated per client ip`() {
        `when`(redisTemplate.opsForValue()).thenReturn(valueOps)
        `when`(valueOps.increment(anyString())).thenAnswer { inv ->
            val key = inv.getArgument<String>(0)
            val next = (counters[key] ?: 0L) + 1L
            counters[key] = next
            next
        }
        `when`(redisTemplate.expire(anyString(), any<Duration>())).thenReturn(true)

        val guard = limiter(limit = 2)
        repeat(2) { assertDoesNotThrow { guard.checkAssertionOptions(request("203.0.113.10")) } }
        assertThrows(ProblemException::class.java) { guard.checkAssertionOptions(request("203.0.113.10")) }
        // 另一 IP 独立计数，不受前一个 IP 打满影响
        assertDoesNotThrow { guard.checkAssertionOptions(request("203.0.113.11")) }
    }

    @Test
    fun `trusted proxy chains anchor on forwarded client ip`() {
        `when`(redisTemplate.opsForValue()).thenReturn(valueOps)
        `when`(valueOps.increment(anyString())).thenAnswer { inv ->
            val key = inv.getArgument<String>(0)
            val next = (counters[key] ?: 0L) + 1L
            counters[key] = next
            next
        }
        `when`(redisTemplate.expire(anyString(), any<Duration>())).thenReturn(true)

        val guard = limiter(limit = 1, trustedProxies = "10.0.0.0/8")
        assertDoesNotThrow { guard.checkAssertionOptions(request("10.0.0.5", xff = "203.0.113.77, 10.0.0.5")) }
        assertThrows(ProblemException::class.java) {
            guard.checkAssertionOptions(request("10.0.0.5", xff = "203.0.113.77, 10.0.0.5"))
        }
        // 计数键以解析后的客户端 IP（XFF 最右非可信）为锚，而非代理地址
        assertEquals(2L, counters["authn:passkey:rl:203.0.113.77"])
    }

    @Test
    fun `non-positive limit disables rate limiting`() {
        val guard = limiter(limit = 0)
        repeat(100) {
            assertDoesNotThrow { guard.checkAssertionOptions(request("203.0.113.12")) }
        }
    }

    @Test
    fun `controller assertion options is rate limited before startLogin`() {
        `when`(redisTemplate.opsForValue()).thenReturn(valueOps)
        `when`(valueOps.increment(anyString())).thenAnswer { inv ->
            val key = inv.getArgument<String>(0)
            val next = (counters[key] ?: 0L) + 1L
            counters[key] = next
            next
        }
        `when`(redisTemplate.expire(anyString(), any<Duration>())).thenReturn(true)
        `when`(
            webAuthnService.startLogin(anyLong(), any(), any())
        ).thenReturn(WebAuthnLoginResp(challenge = "c", rpId = "localhost", timeout = 60000))

        val controller = WebAuthnController(webAuthnService, limiter(limit = 3))
        RequestContext.setTenantId(202L)
        try {
            val req = WebAuthnAssertionOptionsReq(userIdentifier = "alice")
            repeat(3) {
                val resp = controller.assertionOptions(req, request("203.0.113.13"))
                assertEquals("c", resp.challenge)
            }
            // 超限：异常抛出且不再触达服务层（不产生新挑战行）
            assertThrows(ProblemException::class.java) {
                controller.assertionOptions(req, request("203.0.113.13"))
            }
            verify(webAuthnService, times(3)).startLogin(anyLong(), any(), any())
        } finally {
            RequestContext.clear()
        }
    }
}
