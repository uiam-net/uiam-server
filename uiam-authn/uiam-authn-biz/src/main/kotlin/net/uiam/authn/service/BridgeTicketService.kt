package net.uiam.authn.service

import tools.jackson.databind.DeserializationFeature
import tools.jackson.databind.json.JsonMapper
import org.slf4j.LoggerFactory
import org.springframework.data.redis.core.RedisTemplate
import org.springframework.stereotype.Service
import net.uiam.authn.domain.resp.AuthTokenResp
import net.uiam.authn.flow.domain.resp.FlowInstanceResp
import java.security.SecureRandom
import java.time.Duration

/**
 * Bridge 一次性票据服务（task-6，spec §3.1；task-14 增 flow continuation 携带）
 *
 * 整页跳转型社交登录的令牌传递：connector REDIRECT 回调完成登录后，把签发的
 * [AuthTokenResp]（含 JWT access_token）换成一个 60s 一次性 bridgeToken，
 * 由托管页 `/login?bridge={token}` 调 `POST /v1/authn/bridge/consume` 换回。
 *
 * Redis Key: authn:bridge:{bridgeToken} = [TicketValue] 的 Jackson JSON（字段演进安全）
 * TTL: 60s（回跳 + consume 的短窗口，窃听窗口最小化）
 *
 * 安全设计（与 QrLoginSessionService/MfaPendingTokenService 同族）：
 * - bridgeToken：SecureRandom 32 字节 hex（64 字符），不透明、不可枚举，即持有即凭证；
 * - 一次性：consume 先原子 delete 占位（handOffToken 同款），删除成功者才有消费权；
 *   并发输家得到"已消费"语义（null），不产生重复交付、凭证不可复制；
 * - JWT 只存 Redis，不落回跳 URL / 访问日志 / Referer；
 * - 损坏数据 fail-closed：反序列化失败按无效票据处理（返回 null），不抛 500。
 *
 * task-14：票据值由裸 AuthTokenResp 演进为 [TicketValue] 包装（token + 可选
 * flow continuation）。读取双形状兼容：旧形状（裸 AuthTokenResp JSON，60s TTL
 * 只跨一次发布窗口）回退按裸 token 解析，flow 恒 null。
 *
 * @author UIAM Team
 * @since 2026-09-07
 */
@Service
class BridgeTicketService(
    private val redisTemplate: RedisTemplate<String, String>,
) : IBridgeTicketService {

    private val logger = LoggerFactory.getLogger(BridgeTicketService::class.java)

    private val objectMapper = JsonMapper.builder()
        .findAndAddModules()
        .disable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
        .build()

    private val secureRandom = SecureRandom()

    companion object {
        private const val KEY_PREFIX = "authn:bridge:"

        /** 票据有效期 60s */
        private val TICKET_TTL: Duration = Duration.ofSeconds(60)
    }

    /** 票据值（task-14 包装形状）：token + 可选 flow continuation（result 已由签发方剥离） */
    private data class TicketValue(
        val token: AuthTokenResp? = null,
        val flow: FlowInstanceResp? = null,
    )

    override fun issue(token: AuthTokenResp): String = write(token, null)

    override fun issueWithFlow(token: AuthTokenResp, flow: FlowInstanceResp): String = write(token, flow)

    override fun consume(bridgeToken: String): AuthTokenResp? = consumeWithFlow(bridgeToken)?.token

    override fun consumeWithFlow(bridgeToken: String): IBridgeTicketService.BridgeTicketContent? {
        if (bridgeToken.isBlank()) return null
        val key = KEY_PREFIX + bridgeToken
        val value = redisTemplate.opsForValue().get(key) ?: return null

        // 一次性票据：原子 delete 占位（QrLoginSessionService.handOffToken 同款）——
        // 删除成功者才有消费权；并发输家 delete 返回 false，视为已消费返回 null。
        // 杜绝 get→delete 窗口内双方都拿到 JWT 的静默凭证复制（R1 Important）。
        if (redisTemplate.delete(key) != true) {
            return null
        }

        return readValue(value)
    }

    private fun write(token: AuthTokenResp, flow: FlowInstanceResp?): String {
        val bridgeToken = generateBridgeToken()
        val key = KEY_PREFIX + bridgeToken
        redisTemplate.opsForValue().set(
            key,
            objectMapper.writeValueAsString(TicketValue(token = token, flow = flow)),
            TICKET_TTL,
        )
        logger.debug("Bridge ticket issued: ttl={}s, withFlow={}", TICKET_TTL.seconds, flow != null)
        return bridgeToken
    }

    /** 双形状兼容读取：新包装形状优先，旧裸 AuthTokenResp 形状回退（flow 恒 null） */
    private fun readValue(value: String): IBridgeTicketService.BridgeTicketContent? {
        val wrapper = runCatching { objectMapper.readValue(value, TicketValue::class.java) }.getOrNull()
        if (wrapper?.token != null) {
            return IBridgeTicketService.BridgeTicketContent(token = wrapper.token!!, flow = wrapper.flow)
        }
        // 旧形状（task-14 之前签发的裸 AuthTokenResp JSON，60s TTL 只跨一次发布窗口）
        val legacy = runCatching { objectMapper.readValue(value, AuthTokenResp::class.java) }.getOrNull()
        if (legacy != null) {
            return IBridgeTicketService.BridgeTicketContent(token = legacy, flow = null)
        }
        logger.warn("Bridge ticket value corrupted")
        return null
    }

    /** bridgeToken：SecureRandom 32 字节 hex（64 字符，不透明、不可枚举） */
    private fun generateBridgeToken(): String {
        val bytes = ByteArray(32)
        secureRandom.nextBytes(bytes)
        return bytes.joinToString("") { "%02x".format(it) }
    }
}
