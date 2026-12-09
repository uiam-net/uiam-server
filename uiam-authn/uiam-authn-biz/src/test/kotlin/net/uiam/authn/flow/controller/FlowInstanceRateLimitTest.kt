package net.uiam.authn.flow.controller

import jakarta.servlet.http.HttpServletRequest
import java.util.concurrent.ConcurrentHashMap
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import org.junit.jupiter.api.Assertions.assertDoesNotThrow
import org.junit.jupiter.api.Test
import org.mockito.ArgumentMatchers.any
import org.mockito.ArgumentMatchers.anyString
import org.mockito.ArgumentMatchers.eq
import org.mockito.Mockito.mock
import org.mockito.Mockito.times
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.springframework.data.redis.core.RedisTemplate
import org.springframework.data.redis.core.ValueOperations
import org.springframework.http.HttpStatus
import net.uiam.authn.flow.domain.req.FlowInstanceCreateReq
import net.uiam.authn.flow.domain.resp.FlowInstanceResp
import net.uiam.authn.flow.engine.FlowEngine
import net.uiam.authn.support.FlowCreationRateLimiter
import net.uiam.authn.support.QrClientIpResolver
import net.uiam.core.exception.UiamProblemCodes
import tech.zhenbei.unilibs.rest.problem.ProblemException
import tech.zhenbei.unilibs.rest.problem.ProblemRegistry

/**
 * 匿名 flow 会话创建端点 IP 限流（终审 I4）：
 * - `POST /v1/authn/flow-instances` permitAll 且每次调用产生 DB 解析查询 + Redis 会话写
 *   （15min 滑动 TTL）——按 IP 限流收口创建洪水（识别爆破另有 identifier 级 tracker）；
 * - 默认 30/min/IP：阈值内放行、超限抛 RATE_LIMIT_EXCEEDED（HTTP 429）且**不触达引擎**
 *   （不产生会话写入）；不同 IP 计数隔离；`<=0` 显式关闭；
 * - 限流在引擎 start 之前（与 PasskeyRateLimiter 挂 assertion options 同位语义）。
 *
 * 断言边界说明：与 PasskeyAssertionRateLimitTest 同法——纯 Mockito 单测（无 Spring
 * 上下文/真实 Redis），RedisTemplate 以内存 map 模拟（increment/expire 语义齐全）。
 */
class FlowInstanceRateLimitTest {

    @org.junit.jupiter.api.BeforeEach
    fun registerProblemCodes() {
        // statusForCode 依赖注册过的码表（生产由 UiamProblemContractConfiguration 装配期注册）
        UiamProblemCodes.registerAll()
    }

    // ---------- 内存 Redis ----------
    private val counters = ConcurrentHashMap<String, Long>()

    private val valueOps: ValueOperations<String, String> =
        mock(ValueOperations::class.java) as ValueOperations<String, String>
    private val redisTemplate: RedisTemplate<String, String> =
        mock(RedisTemplate::class.java) as RedisTemplate<String, String>

    private val engine = mock(FlowEngine::class.java)

    private fun limiter(limit: Long, trustedProxies: String = "") = FlowCreationRateLimiter(
        redisTemplate = redisTemplate,
        clientIpResolver = QrClientIpResolver(trustedProxies),
        creationRateLimitPerMinute = limit,
    )

    private fun request(remoteAddr: String, xff: String? = null): HttpServletRequest =
        mock(HttpServletRequest::class.java).apply {
            `when`(this.remoteAddr).thenReturn(remoteAddr)
            `when`(this.getHeader("X-Forwarded-For")).thenReturn(xff)
        }

    private fun stubInMemoryRedis() {
        `when`(redisTemplate.opsForValue()).thenReturn(valueOps)
        `when`(valueOps.increment(anyString())).thenAnswer { inv ->
            val key = inv.getArgument<String>(0)
            val next = (counters[key] ?: 0L) + 1L
            counters[key] = next
            next
        }
        `when`(redisTemplate.expire(anyString(), any<java.time.Duration>())).thenReturn(true)
    }

    @Test
    fun `allows up to limit per ip per minute and expires the window`() {
        stubInMemoryRedis()

        val limit = 30L
        val guard = limiter(limit)
        repeat(limit.toInt()) {
            assertDoesNotThrow { guard.checkCreation(request("203.0.113.9")) }
        }
        // 第 31 次（阈值+1）超限
        val ex = assertFailsWith<ProblemException> {
            guard.checkCreation(request("203.0.113.9"))
        }
        assertEquals(429, ProblemRegistry.statusForCode(ex.code), "RATE_LIMIT_EXCEEDED 应映射 429")
        assertEquals("rate_limit_exceeded", ex.code, "RATE_LIMIT_EXCEEDED 业务码")
        // 窗口首次写入时设置 1min 过期
        verify(redisTemplate).expire(eq("authn:flow:rl:203.0.113.9"), any<java.time.Duration>())
    }

    @Test
    fun `counts are isolated per client ip`() {
        stubInMemoryRedis()

        val guard = limiter(limit = 2)
        repeat(2) { assertDoesNotThrow { guard.checkCreation(request("203.0.113.10")) } }
        assertFailsWith<ProblemException> { guard.checkCreation(request("203.0.113.10")) }
        // 另一 IP 独立计数，不受前一个 IP 打满影响
        assertDoesNotThrow { guard.checkCreation(request("203.0.113.11")) }
    }

    @Test
    fun `trusted proxy chains anchor on forwarded client ip`() {
        stubInMemoryRedis()

        val guard = limiter(limit = 1, trustedProxies = "10.0.0.0/8")
        assertDoesNotThrow { guard.checkCreation(request("10.0.0.5", xff = "203.0.113.77, 10.0.0.5")) }
        assertFailsWith<ProblemException> {
            guard.checkCreation(request("10.0.0.5", xff = "203.0.113.77, 10.0.0.5"))
        }
        // 计数键以解析后的客户端 IP（XFF 最右非可信）为锚，而非代理地址
        assertEquals(2L, counters["authn:flow:rl:203.0.113.77"])
    }

    @Test
    fun `non-positive limit disables rate limiting`() {
        val guard = limiter(limit = 0)
        repeat(100) {
            assertDoesNotThrow { guard.checkCreation(request("203.0.113.12")) }
        }
    }

    @Test
    fun `controller start is rate limited before engine start`() {
        stubInMemoryRedis()
        // any() 返回值进 Kotlin 非空参数需 Elvis 兜底（仓内既有约定，见 FlowEngineFullFlowTest）
        `when`(engine.start(any(FlowInstanceCreateReq::class.java) ?: FlowInstanceCreateReq()))
            .thenReturn(FlowInstanceResp(flowToken = "t"))

        val controller = FlowInstanceController(engine, limiter(limit = 3))
        val req = FlowInstanceCreateReq(flowSlug = "default-authentication")
        repeat(3) {
            assertEquals("t", controller.start(req, request("203.0.113.13")).flowToken)
        }
        // 超限：异常抛出且不再触达引擎（不产生新会话写入）
        assertFailsWith<ProblemException> {
            controller.start(req, request("203.0.113.13"))
        }
        verify(engine, times(3)).start(any(FlowInstanceCreateReq::class.java) ?: req)
    }
}
