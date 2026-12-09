package net.uiam.authn.service

import org.slf4j.LoggerFactory
import org.springframework.data.redis.core.RedisTemplate
import org.springframework.stereotype.Service
import java.time.Duration
import java.util.UUID

/**
 * 租户选择临时凭证服务（selectionToken）
 *
 * 多租户用户登录（未指定租户）且密码验证通过后，签发短时一次性凭证；
 * 前端携带 selectionToken + tenantCode 调用 /v1/login/select-tenant 免密换取目标租户的 token。
 *
 * 与 [MfaPendingTokenService] 同构：密码通过后的"二段决策"短时凭证。
 *
 * Redis Key: tenant:selection:{token}，value 第一行 identifier，第二行逗号分隔的候选租户 code。
 * 候选集合只包含"密码已验证通过"的租户——免密选择不能跨越凭据边界。
 *
 * TTL: 5 分钟，一次性（读取即删除）。
 *
 * @author UIAM Team
 * @since 2026-09-02
 */
@Service
class TenantSelectionTokenService(
    private val redisTemplate: RedisTemplate<String, String>,
) {
    private val logger = LoggerFactory.getLogger(TenantSelectionTokenService::class.java)

    companion object {
        private const val KEY_PREFIX = "tenant:selection:"
        private val TOKEN_TTL = Duration.ofMinutes(5)
        private val LINE_SEPARATOR = "\n"
        private val CODE_SEPARATOR = ","
    }

    /**
     * 生成租户选择临时凭证
     *
     * @param identifier 登录标识符（凭证与标识符绑定，防跨账号盗用）
     * @param verifiedTenantCodes 密码验证通过的候选租户 code 集合
     * @return selectionToken
     */
    fun createSelectionToken(identifier: String, verifiedTenantCodes: Collection<String>): String {
        val token = UUID.randomUUID().toString().replace("-", "")
        val value = identifier + LINE_SEPARATOR + verifiedTenantCodes.joinToString(CODE_SEPARATOR)
        redisTemplate.opsForValue().set(KEY_PREFIX + token, value, TOKEN_TTL)
        logger.debug("Tenant selection token created: identifier={}, candidates={}", identifier, verifiedTenantCodes.size)
        return token
    }

    /**
     * 验证并消费临时凭证（GETDEL 原子一次性——get-then-delete 两步在并发下会被双读绕过）
     *
     * @param selectionToken 登录时下发的凭证
     * @param identifier 本次请求的标识符（必须与凭证绑定的标识符一致）
     * @return 密码已验证的候选租户 code 集合；凭证无效/过期/标识符不匹配返回 null
     */
    fun consumeSelectionToken(selectionToken: String, identifier: String): Set<String>? {
        val key = KEY_PREFIX + selectionToken
        val value = redisTemplate.opsForValue().getAndDelete(key) ?: return null

        val lines = value.split(LINE_SEPARATOR)
        if (lines.size < 2) {
            logger.warn("Tenant selection token value corrupted")
            return null
        }
        if (!lines[0].equals(identifier, ignoreCase = false)) {
            logger.warn("Tenant selection token identifier mismatch")
            return null
        }
        return lines[1].split(CODE_SEPARATOR).filter { it.isNotBlank() }.toSet()
    }
}
