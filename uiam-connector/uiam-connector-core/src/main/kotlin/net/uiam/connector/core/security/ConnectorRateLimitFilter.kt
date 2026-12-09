package net.uiam.connector.core.security

import jakarta.servlet.FilterChain
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.slf4j.LoggerFactory
import org.springframework.beans.factory.ObjectProvider
import org.springframework.data.redis.core.RedisTemplate
import org.springframework.http.HttpHeaders
import org.springframework.web.filter.OncePerRequestFilter
import org.springframework.web.servlet.HandlerExceptionResolver
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.businessProblem
import net.uiam.core.web.MvcExceptionDelegate
import java.time.Duration

/**
 * Connector API 速率限制过滤器
 *
 * 对 /v1/connectors/ 路径下的公开端点实施基于 IP + Space 维度的速率限制。
 * 使用 Redis 滑动窗口计数器实现。
 *
 * 超限不再手写响应体，而是交给 MVC 异常解析器（统一错误出口，见 [MvcExceptionDelegate]）：
 * 429 problem+json，码 `rate_limit_exceeded`，并带 `Retry-After`（秒）。
 *
 * @author UIAM Team
 * @since 2026-04-10
 */
class ConnectorRateLimitFilter(
    private val redisTemplate: RedisTemplate<String, Any>,
    private val properties: RateLimitProperties,
    /** 统一错误出口的委托对象；缺席时只写状态码 */
    private val exceptionResolvers: ObjectProvider<HandlerExceptionResolver>? = null,
) : OncePerRequestFilter() {

    private val logger = LoggerFactory.getLogger(ConnectorRateLimitFilter::class.java)

    companion object {
        private const val CONNECTOR_PATH_PREFIX = "/v1/connectors"
        private const val RATE_LIMIT_MIN_KEY_PREFIX = "ratelimit:connector:min:"
        private const val RATE_LIMIT_HOUR_KEY_PREFIX = "ratelimit:connector:hr:"
    }

    override fun shouldNotFilter(request: HttpServletRequest): Boolean {
        return !request.requestURI.startsWith(CONNECTOR_PATH_PREFIX)
    }

    override fun doFilterInternal(
        request: HttpServletRequest,
        response: HttpServletResponse,
        filterChain: FilterChain,
    ) {
        if (!properties.enabled) {
            filterChain.doFilter(request, response)
            return
        }

        val clientIp = resolveClientIp(request)
        val spaceId = request.getParameter("space_id") ?: "unknown"
        val dimension = "$clientIp:$spaceId"

        val minuteKey = RATE_LIMIT_MIN_KEY_PREFIX + dimension
        val hourKey = RATE_LIMIT_HOUR_KEY_PREFIX + dimension

        // 分钟级计数
        val minuteCount = incrementAndGet(minuteKey, Duration.ofSeconds(60))
        if (minuteCount > properties.permitsPerMinute) {
            logger.warn("Rate limit exceeded (per minute): dimension={}, count={}, limit={}",
                dimension, minuteCount, properties.permitsPerMinute)
            reject(request, response, "请求过于频繁，请稍后再试", retryAfterSeconds = 60)
            return
        }

        // 小时级计数
        val hourCount = incrementAndGet(hourKey, Duration.ofSeconds(3600))
        if (hourCount > properties.permitsPerHour) {
            logger.warn("Rate limit exceeded (per hour): dimension={}, count={}, limit={}",
                dimension, hourCount, properties.permitsPerHour)
            reject(request, response, "请求次数已达上限，请稍后再试", retryAfterSeconds = 3600)
            return
        }

        filterChain.doFilter(request, response)
    }

    private fun incrementAndGet(key: String, ttl: Duration): Long {
        val count = redisTemplate.opsForValue().increment(key) ?: 1L
        if (count == 1L) {
            redisTemplate.expire(key, ttl)
        }
        return count
    }

    private fun resolveClientIp(request: HttpServletRequest): String {
        val forwarded = request.getHeader("X-Forwarded-For")
        if (!forwarded.isNullOrBlank()) {
            return forwarded.split(",").first().trim()
        }
        val realIp = request.getHeader("X-Real-IP")
        if (!realIp.isNullOrBlank()) {
            return realIp.trim()
        }
        return request.remoteAddr
    }

    /** 超限：`Retry-After` + 统一错误出口（解析器缺席时只写状态码）。 */
    private fun reject(
        request: HttpServletRequest,
        response: HttpServletResponse,
        message: String,
        retryAfterSeconds: Long,
    ) {
        response.setHeader(HttpHeaders.RETRY_AFTER, retryAfterSeconds.toString())
        val resolvers = exceptionResolvers
        if (resolvers != null &&
            MvcExceptionDelegate.resolve(resolvers, request, response, businessProblem(ErrorCodeEnum.RATE_LIMIT_EXCEEDED, message))
        ) {
            return
        }
        response.status = 429
    }
}
