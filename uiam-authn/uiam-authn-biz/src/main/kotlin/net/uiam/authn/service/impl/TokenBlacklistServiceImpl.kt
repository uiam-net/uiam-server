package net.uiam.authn.service.impl

import net.uiam.authn.domain.model.BlacklistInfo
import net.uiam.authn.service.ITokenBlacklistService
import org.slf4j.LoggerFactory
import org.springframework.data.redis.core.RedisTemplate
import org.springframework.stereotype.Service
import java.time.Duration

/**
 * Token 黑名单服务
 *
 * 基于 Redis 存储已撤销的 Token（JTI），用于：
 * - 登出后使 Token 失效
 * - 刷新 Token 后使旧 Token 失效
 * - 管理员强制用户登出
 *
 * Redis Key 设计：
 * - token:blacklist:{jti} - 黑名单条目
 * - TTL: 与原 Token 剩余有效期一致
 *
 * @author UIAM Team
 */
@Service
open class TokenBlacklistServiceImpl(
    private val redisTemplate: RedisTemplate<String, String>
) : ITokenBlacklistService {

    // 081：黑名单命中计数（撤销健康度——登出/管理吊销各拦了多少请求）
    private var authnMetrics: net.uiam.authn.metrics.AuthnMetrics? = null

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    fun setAuthnMetrics(metrics: net.uiam.authn.metrics.AuthnMetrics) {
        this.authnMetrics = metrics
    }


    private val logger = LoggerFactory.getLogger(TokenBlacklistServiceImpl::class.java)

    companion object {
        private const val BLACKLIST_KEY_PREFIX = "token:blacklist:"
        private const val REASON_LOGOUT = "logout"
        private const val REASON_REFRESH = "refresh"
        private const val REASON_ADMIN_REVOKE = "admin_revoke"
        private const val REASON_PASSWORD_CHANGE = "password_change"

        // 默认黑名单保留时间（7天），应该大于等于最长的 Token 有效期
        private val DEFAULT_TTL = Duration.ofDays(7)
    }

    /**
     * 将 Token 加入黑名单
     *
     * @param jti Token 的 JWT ID
     * @param reason 加入黑名单的原因
     * @param ttl Token 剩余有效期（用于设置黑名单条目的过期时间）
     */
    override fun addToBlacklist(jti: String, reason: String, ttl: Duration?) {
        val key = buildKey(jti)
        val effectiveTtl = ttl ?: DEFAULT_TTL

        logger.debug("Adding token to blacklist: jti={}, reason={}, ttl={}", jti, reason, effectiveTtl)

        // 存储原因和时间戳
        val value = "$reason:${System.currentTimeMillis()}"
        redisTemplate.opsForValue().set(key, value, effectiveTtl)

        logger.info("Token added to blacklist: jti={}", jti)
    }

    /**
     * 检查 Token 是否在黑名单中
     *
     * @param jti Token 的 JWT ID
     * @return true 如果 Token 已被撤销（在黑名单中）
     */
    override fun isBlacklisted(jti: String): Boolean {
        val key = buildKey(jti)
        val exists = redisTemplate.hasKey(key) == true

        if (exists) {
            logger.debug("Token found in blacklist: jti={}", jti)
            // 命中原因（存储值格式 reason:timestamp）作为标签，取不到时归为 unknown
            val reason = redisTemplate.opsForValue().get(key)?.substringBefore(':')?.ifBlank { "unknown" } ?: "unknown"
            authnMetrics?.blacklistHit(reason)
        }

        return exists
    }

    /**
     * 从黑名单中移除 Token
     *
     * 通常不需要手动移除，因为黑名单条目会自动过期
     * 但在某些情况下（如测试或管理操作）可能需要
     *
     * @param jti Token 的 JWT ID
     */
    override fun removeFromBlacklist(jti: String) {
        val key = buildKey(jti)
        val deleted = redisTemplate.delete(key) == true

        if (deleted) {
            logger.info("Token removed from blacklist: jti={}", jti)
        }
    }

    /**
     * 获取黑名单条目信息
     *
     * @param jti Token 的 JWT ID
     * @return 黑名单信息（原因和时间），如果不在黑名单中返回 null
     */
    open fun getBlacklistInfo(jti: String): BlacklistInfo? {
        val key = buildKey(jti)
        val value = redisTemplate.opsForValue().get(key) ?: return null

        val parts = value.split(":", limit = 2)
        return if (parts.size == 2) {
            BlacklistInfo(
                jti = jti,
                reason = parts[0],
                timestamp = parts[1].toLongOrNull() ?: 0L
            )
        } else {
            BlacklistInfo(jti = jti, reason = value, timestamp = 0L)
        }
    }

    /**
     * 批量将 Token 加入黑名单
     *
     * @param jtis Token JTI 列表
     * @param reason 加入黑名单的原因
     * @param ttl Token 剩余有效期
     */
    override fun addAllToBlacklist(jtis: Collection<String>, reason: String, ttl: Duration?) {
        if (jtis.isEmpty()) {
            return
        }

        val effectiveTtl = ttl ?: DEFAULT_TTL
        val value = "$reason:${System.currentTimeMillis()}"

        logger.debug("Adding {} tokens to blacklist, reason={}", jtis.size, reason)

        // 使用 pipeline 批量操作提高性能
        redisTemplate.executePipelined { connection ->
            jtis.forEach { jti ->
                val key = buildKey(jti)
                connection.stringCommands().setEx(
                    key.toByteArray(),
                    effectiveTtl.seconds,
                    value.toByteArray()
                )
            }
            null
        }

        logger.info("Added {} tokens to blacklist", jtis.size)
    }

    /**
     * 因登出将 Token 加入黑名单
     */
    override fun blacklistOnLogout(jti: String, ttl: Duration?) {
        addToBlacklist(jti, REASON_LOGOUT, ttl)
    }

    /**
     * 因刷新将旧 Token 加入黑名单
     */
    override fun blacklistOnRefresh(jti: String, ttl: Duration?) {
        addToBlacklist(jti, REASON_REFRESH, ttl)
    }

    /**
     * 因管理员撤销将 Token 加入黑名单
     */
    open fun blacklistOnAdminRevoke(jti: String, ttl: Duration? = null) {
        addToBlacklist(jti, REASON_ADMIN_REVOKE, ttl)
    }

    /**
     * 因密码修改将 Token 加入黑名单
     */
    open fun blacklistOnPasswordChange(jti: String, ttl: Duration? = null) {
        addToBlacklist(jti, REASON_PASSWORD_CHANGE, ttl)
    }

    /**
     * 构建 Redis Key
     */
    private fun buildKey(jti: String): String {
        return "$BLACKLIST_KEY_PREFIX$jti"
    }
}
