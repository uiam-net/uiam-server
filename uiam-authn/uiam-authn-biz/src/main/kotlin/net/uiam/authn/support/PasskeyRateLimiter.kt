package net.uiam.authn.support

import jakarta.servlet.http.HttpServletRequest
import org.slf4j.LoggerFactory
import org.springframework.beans.factory.annotation.Value
import org.springframework.data.redis.core.RedisTemplate
import org.springframework.stereotype.Component
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import java.time.Duration

/**
 * Passkey 匿名端点 IP 限流器（终审 F-3）。
 *
 * 背景：`POST /v1/authn/passkey/assertion/options` 对托管登录页 permitAll，且每次
 * 调用都会在 `authn_webauthn_challenges` 插入一条挑战行——匿名无界即可被灌表，同时
 * allowCredentials 有/无差异可用于用户枚举探测。照抄
 * [QrLoginSessionService]（QR create/poll）+ [QrClientIpResolver]（可信代理感知）
 * 的既有 IP 限流模式：窗口计数（Redis INCR + 1min EXPIRE），超限抛
 * RATE_LIMIT_EXCEEDED（HTTP 429）。
 *
 * - 限流锚点与 QR 一致：经 [QrClientIpResolver] 解析（remoteAddr 可信时才采信 XFF），
 *   复用 `uiam.authn.qr.trusted-proxies` 配置，不另设第二套代理语义；
 * - 阈值独立新配置项 `uiam.authn.passkey.assertion-rate-limit-per-minute`（默认 10，
 *   正常一次 passkey ceremony 只发 1 次选项请求，10/min/IP 已远超人类节奏）；
 *   配置 <=0 视为显式关闭限流（不建议，仅排障用）；
 * - 当前仅挂在 assertion options（唯一匿名+写库的 passkey 端点）；assertion result
 *   虽匿名但不写挑战行，沿用登录失败锁定体系。
 *
 * @author UIAM Team
 * @since 2026-09-07
 */
@Component
class PasskeyRateLimiter(
    private val redisTemplate: RedisTemplate<String, String>,
    private val clientIpResolver: QrClientIpResolver,
    @Value("\${uiam.authn.passkey.assertion-rate-limit-per-minute:10}")
    private val assertionRateLimitPerMinute: Long = 10,
) {

    private val logger = LoggerFactory.getLogger(PasskeyRateLimiter::class.java)

    /**
     * assertion options 端点限流入口：解析客户端 IP → 窗口计数 → 超限 429。
     *
     * @param request 当前请求（IP 解析与限流同源）
     */
    fun checkAssertionOptions(request: HttpServletRequest) {
        if (assertionRateLimitPerMinute <= 0) {
            logger.debug("Passkey assertion rate limit disabled (<=0)")
            return
        }
        val clientIp = clientIpResolver.resolve(request)
        val key = RATE_LIMIT_KEY_PREFIX + clientIp
        val count = redisTemplate.opsForValue().increment(key) ?: 1L
        if (count == 1L) {
            redisTemplate.expire(key, Duration.ofMinutes(1))
        }
        if (count > assertionRateLimitPerMinute) {
            throwError(ErrorCodeEnum.RATE_LIMIT_EXCEEDED, "请求过于频繁，请稍后再试")
        }
    }

    companion object {
        /** Redis key：authn:passkey:rl:{ip}（1min 滑窗计数，与 QR authn:qr:rl:{ip}:{action} 同族） */
        private const val RATE_LIMIT_KEY_PREFIX = "authn:passkey:rl:"
    }
}
