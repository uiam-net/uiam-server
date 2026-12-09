package net.uiam.authn.tracker

import net.uiam.authn.config.LoginSecurityProperties
import net.uiam.authn.service.ILoginAttemptTracker
import org.springframework.data.redis.core.RedisTemplate
import org.springframework.stereotype.Service
import java.time.Duration

/**
 * 登录尝试服务
 *
 * 跟踪用户登录失败次数，实现账户锁定功能
 *
 * @author UIAM Team
 * @since 2026-02-07
 */
@Service
class RedisLoginAttemptTracker(
    private val redisTemplate: RedisTemplate<String, Any>,
    private val loginSecurityProperties: LoginSecurityProperties
) : ILoginAttemptTracker {

    // 081：登录成败指标收口点（/v1/login 与 password grant 共用本 tracker）；
    // 可空构造默认——单测/裁剪部署无 meter 时不埋点
    private var authnMetrics: net.uiam.authn.metrics.AuthnMetrics? = null

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    fun setAuthnMetrics(metrics: net.uiam.authn.metrics.AuthnMetrics) {
        this.authnMetrics = metrics
    }

    companion object {
        private const val LOGIN_ATTEMPT_KEY_PREFIX = "login:attempt:"
        private const val LOGIN_LOCK_KEY_PREFIX = "login:lock:"
    }

    /**
     * 记录登录失败
     *
     * @param identifier 用户标识（用户名或 IP 地址）
     * @return 当前失败次数
     */
    override fun loginFailed(identifier: String): Int {
        authnMetrics?.loginFailure()
        val key = loginAttemptKey(identifier)
        val count = redisTemplate.opsForValue().increment(key) ?: 1L

        // 设置过期时间（统计时间窗口）
        redisTemplate.expire(
            key,
            Duration.ofMinutes(loginSecurityProperties.attemptsWindowMinutes.toLong())
        )

        // 如果超过最大失败次数，锁定账户
        if (count >= loginSecurityProperties.maxAttempts) {
            lockAccount(identifier)
        }

        return count.toInt()
    }

    /**
     * 记录登录成功
     *
     * @param identifier 用户标识（用户名或 IP 地址）
     */
    override fun loginSucceeded(identifier: String) {
        authnMetrics?.loginSuccess()
        val key = loginAttemptKey(identifier)
        redisTemplate.delete(key)

        // 如果账户被锁定，解锁
        unlockAccount(identifier)
    }

    /**
     * 检查账户是否被锁定
     *
     * @param identifier 用户标识（用户名或 IP 地址）
     * @return 是否被锁定
     */
    override fun isLocked(identifier: String): Boolean {
        val lockKey = lockKey(identifier)
        return redisTemplate.hasKey(lockKey) == true
    }

    /**
     * 获取剩余锁定时间（秒）
     *
     * @param identifier 用户标识（用户名或 IP 地址）
     * @return 剩余锁定时间（秒），0 表示未锁定
     */
    override fun getRemainingLockTime(identifier: String): Long {
        val lockKey = lockKey(identifier)
        return redisTemplate.getExpire(lockKey) ?: 0L
    }

    /**
     * 获取当前失败次数
     *
     * @param identifier 用户标识（用户名或 IP 地址）
     * @return 失败次数
     */
    fun getAttemptCount(identifier: String): Long {
        val key = loginAttemptKey(identifier)
        return redisTemplate.opsForValue().get(key) as? Long ?: 0L
    }

    /**
     * 锁定账户
     *
     * @param identifier 用户标识（用户名或 IP 地址）
     */
    private fun lockAccount(identifier: String) {
        val lockKey = lockKey(identifier)
        redisTemplate.opsForValue().set(
            lockKey,
            System.currentTimeMillis(),
            Duration.ofMinutes(loginSecurityProperties.lockoutMinutes.toLong())
        )
    }

    /**
     * 解锁账户
     *
     * @param identifier 用户标识（用户名或 IP 地址）
     */
    private fun unlockAccount(identifier: String) {
        val lockKey = lockKey(identifier)
        redisTemplate.delete(lockKey)
    }

    /**
     * 手动解锁账户（管理员功能）
     *
     * @param identifier 用户标识（用户名或 IP 地址）
     */
    fun unlock(identifier: String) {
        loginSucceeded(identifier)
    }

    /**
     * 生成登录尝试 Key
     */
    private fun loginAttemptKey(identifier: String): String {
        return "$LOGIN_ATTEMPT_KEY_PREFIX$identifier"
    }

    /**
     * 生成锁定 Key
     */
    private fun lockKey(identifier: String): String {
        return "$LOGIN_LOCK_KEY_PREFIX$identifier"
    }
}
