package net.uiam.protocol.oidc.dcr

import jakarta.servlet.http.HttpServletRequest
import org.springframework.data.redis.core.RedisTemplate
import org.springframework.http.HttpStatus
import org.springframework.stereotype.Component
import net.uiam.protocol.oidc.config.OAuth2Properties
import java.time.Duration

/**
 * DCR 注册端点 IP 限流（RFC7591/S091 FR5）
 *
 * 窗口计数（Redis INCR + 1min EXPIRE），照抄 authn `PasskeyRateLimiter` 模式；
 * 阈值 `uiam.oauth2.dcr.rate-limit-per-minute`（默认 30，<=0 关闭）。
 * IP 解析：XFF 首值优先（反代部署），回退 remoteAddr。
 *
 * @author UIAM Team
 * @since 2026-09-17
 */
@Component
open class DcrRateLimiter(
    private val redisTemplate: RedisTemplate<String, String>,
    private val oauth2Properties: OAuth2Properties
) {

    fun checkRegister(request: HttpServletRequest) {
        val limit = oauth2Properties.dcr.rateLimitPerMinute
        if (limit <= 0) {
            return
        }
        val key = RATE_LIMIT_KEY_PREFIX + resolveClientIp(request)
        val count = redisTemplate.opsForValue().increment(key) ?: 1L
        if (count == 1L) {
            redisTemplate.expire(key, Duration.ofMinutes(1))
        }
        if (count > limit) {
            throw DcrMetadataException("rate_limited", "注册请求过于频繁，请稍后再试", HttpStatus.TOO_MANY_REQUESTS)
        }
    }

    private fun resolveClientIp(request: HttpServletRequest): String {
        val forwarded = request.getHeader("X-Forwarded-For")
            ?.split(",")
            ?.firstOrNull()
            ?.trim()
            ?.takeIf { it.isNotEmpty() }
        return forwarded ?: request.remoteAddr
    }

    companion object {
        /** Redis key：protocol:dcr:rl:{ip}（1min 滑窗计数，与 authn:passkey:rl 同族） */
        private const val RATE_LIMIT_KEY_PREFIX = "protocol:dcr:rl:"
    }
}
