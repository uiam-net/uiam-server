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
 * 认证 flow 会话创建端点 IP 限流器（终审 I4）。
 *
 * 背景：`POST /v1/authn/flow-instances` 对托管登录页 permitAll（spec §6.2 匿名执行面），
 * 每次调用 = flow 解析 DB 查询 + 策略评估 + Redis 会话写（15min 滑动 TTL）——匿名无界
 * 即可按请求速率 × 会话 TTL 放大会话存储与识别查询压力（识别爆破本身有 identifier 级
 * tracker 收口，会话创建洪水此前无收口）。照抄 [PasskeyRateLimiter] /
 * [QrLoginSessionService] 的既有 IP 限流模式：窗口计数（Redis INCR + 1min EXPIRE），
 * 超限抛 RATE_LIMIT_EXCEEDED（HTTP 429）。
 *
 * - 限流锚点与既有先例一致：经 [QrClientIpResolver] 解析（remoteAddr 可信时才采信 XFF），
 *   复用 `uiam.authn.qr.trusted-proxies` 配置，不另设第二套代理语义；
 * - 阈值新配置项 `uiam.authn.flow.creation-rate-limit-per-minute`（默认 30）：既有先例
 *   passkey assertion options 与 QR create 均为 10/min/IP（单动作单请求），flow 会话创建
 *   是页面加载/登录尝试级动作（频率更高、且托管页所有登录路径都从它开始），取 30/min/IP
 *   对人类节奏（刷新/重试）余量充足，同时把单 IP 匿名会话创建封顶在 ~4.3 万/日；
 *   配置 <=0 视为显式关闭限流（不建议，仅排障用）。
 *
 * @author UIAM Team
 * @since 2026-09-19
 */
@Component
class FlowCreationRateLimiter(
    private val redisTemplate: RedisTemplate<String, String>,
    private val clientIpResolver: QrClientIpResolver,
    @Value("\${uiam.authn.flow.creation-rate-limit-per-minute:30}")
    private val creationRateLimitPerMinute: Long = 30,
) {

    private val logger = LoggerFactory.getLogger(FlowCreationRateLimiter::class.java)

    /**
     * flow 会话创建端点限流入口：解析客户端 IP → 窗口计数 → 超限 429。
     *
     * @param request 当前请求（IP 解析与限流同源）
     */
    fun checkCreation(request: HttpServletRequest) {
        if (creationRateLimitPerMinute <= 0) {
            logger.debug("Flow creation rate limit disabled (<=0)")
            return
        }
        val clientIp = clientIpResolver.resolve(request)
        val key = RATE_LIMIT_KEY_PREFIX + clientIp
        val count = redisTemplate.opsForValue().increment(key) ?: 1L
        if (count == 1L) {
            redisTemplate.expire(key, Duration.ofMinutes(1))
        }
        if (count > creationRateLimitPerMinute) {
            throwError(ErrorCodeEnum.RATE_LIMIT_EXCEEDED, "请求过于频繁，请稍后再试")
        }
    }

    companion object {
        /** Redis key：authn:flow:rl:{ip}（1min 滑窗计数，与 authn:passkey:rl: / authn:qr:rl: 同族） */
        private const val RATE_LIMIT_KEY_PREFIX = "authn:flow:rl:"
    }
}
