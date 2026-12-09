package net.uiam.authn.service

import org.slf4j.LoggerFactory
import org.springframework.data.redis.core.RedisTemplate
import org.springframework.stereotype.Service
import tools.jackson.databind.ObjectMapper
import tools.jackson.databind.json.JsonMapper
import java.time.Duration
import java.util.UUID

/**
 * MFA 临时凭证服务
 *
 * 登录密码验证通过后，若用户启用了 MFA，生成临时凭证存入 Redis。
 * 前端携带 mfaToken + MFA 验证码调用 /v1/auth/mfa/verify 完成二次验证。
 *
 * Redis Key:
 * - mfa:pending:{token} = MfaLoginContext JSON，TTL 5 分钟
 * - mfa:pending:fail:{token} = 验证码错误次数，TTL 5 分钟（达上限作废 pending token）
 *
 * 消费用 GETDEL 一次性原子完成——get-then-delete 两步在并发下会被双读绕过一次性语义。
 *
 * @author UIAM Team
 * @since 2026-04-10
 */
@Service
class MfaPendingTokenService(
    private val redisTemplate: RedisTemplate<String, String>,
) {
    private val logger = LoggerFactory.getLogger(MfaPendingTokenService::class.java)

    companion object {
        private const val KEY_PREFIX = "mfa:pending:"
        private const val FAIL_KEY_PREFIX = "mfa:pending:fail:"
        private val TOKEN_TTL = Duration.ofMinutes(5)

        /** 单个 mfaToken 允许的验证码错误上限，超过即作废凭证（防 6 位码在线爆破） */
        const val MAX_VERIFY_ATTEMPTS = 5
    }

    /** Kotlin data class 序列化：Jackson 3 + ServiceLoader 注册的 KotlinModule */
    private val objectMapper: ObjectMapper = JsonMapper.builder().findAndAddModules().build()

    /**
     * 生成 MFA 临时凭证
     *
     * @return mfaToken（一次性凭证）
     */
    fun createPendingToken(
        userId: Long,
        username: String,
        tenantCode: String?,
        tenantId: Long?,
        tenantName: String?,
        spaceId: Long?,
    ): String {
        val token = UUID.randomUUID().toString().replace("-", "")
        val value = objectMapper.writeValueAsString(
            MfaLoginContext(
                userId = userId,
                username = username,
                tenantCode = tenantCode,
                tenantId = tenantId,
                tenantName = tenantName,
                spaceId = spaceId,
            )
        )
        redisTemplate.opsForValue().set(KEY_PREFIX + token, value, TOKEN_TTL)
        logger.debug("MFA pending token created: userId={}", userId)
        return token
    }

    /**
     * 非破坏性读取 MFA 临时凭证（验证码校验阶段使用，成功后才 [consumePendingToken]）
     */
    fun peekPendingToken(mfaToken: String): MfaLoginContext? {
        val value = redisTemplate.opsForValue().get(KEY_PREFIX + mfaToken) ?: return null
        return runCatching { objectMapper.readValue(value, MfaLoginContext::class.java) }
            .onFailure { logger.warn("MFA pending token value corrupted: {}", it.message) }
            .getOrNull()
    }

    /**
     * 原子消费 MFA 临时凭证（GETDEL，一次性）
     *
     * @return 解析出的登录上下文，如果无效返回 null
     */
    fun consumePendingToken(mfaToken: String): MfaLoginContext? {
        val value = redisTemplate.opsForValue().getAndDelete(KEY_PREFIX + mfaToken) ?: return null
        redisTemplate.delete(FAIL_KEY_PREFIX + mfaToken)

        return runCatching { objectMapper.readValue(value, MfaLoginContext::class.java) }
            .onFailure { logger.warn("MFA pending token value corrupted: {}", it.message) }
            .getOrNull()
    }

    /**
     * 记录一次验证码校验失败。
     *
     * @return 累计失败次数；达到 [MAX_VERIFY_ATTEMPTS] 时作废 pending token 并返回 -1
     */
    fun recordVerifyFailure(mfaToken: String): Int {
        val failKey = FAIL_KEY_PREFIX + mfaToken
        val count = (redisTemplate.opsForValue().increment(failKey) ?: 1L).toInt()
        redisTemplate.expire(failKey, TOKEN_TTL)
        if (count >= MAX_VERIFY_ATTEMPTS) {
            redisTemplate.delete(KEY_PREFIX + mfaToken)
            redisTemplate.delete(failKey)
            logger.warn("MFA pending token invalidated after {} failed verify attempts", count)
            return -1
        }
        return count
    }
}

/**
 * MFA 临时凭证中携带的登录上下文
 */
data class MfaLoginContext(
    val userId: Long,
    val username: String,
    val tenantCode: String?,
    val tenantId: Long?,
    val tenantName: String?,
    val spaceId: Long?,
)
