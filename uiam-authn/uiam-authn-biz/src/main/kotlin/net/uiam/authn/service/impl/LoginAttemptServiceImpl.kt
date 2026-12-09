package net.uiam.authn.service.impl

import net.uiam.authn.config.LoginSecurityProperties
import net.uiam.authn.domain.entity.LoginAttemptEntity
import net.uiam.authn.domain.req.login.RecordLoginAttemptReq
import net.uiam.authn.domain.resp.LoginAttemptSummary
import net.uiam.authn.domain.resp.LoginBlockResp
import net.uiam.authn.repository.LoginAttemptRepository
import net.uiam.authn.service.ILoginAttemptService
import org.slf4j.LoggerFactory
import org.springframework.stereotype.Service
import java.time.OffsetDateTime

/**
 * 登录尝试服务实现
 *
 * @author UIAM Team
 * @since 2026-02-07
 */
@Service
class LoginAttemptServiceImpl(
    private val loginAttemptStore: LoginAttemptRepository,
    private val securityProperties: LoginSecurityProperties
) : ILoginAttemptService {

    private val logger = LoggerFactory.getLogger(LoginAttemptServiceImpl::class.java)

    override fun recordAttempt(request: RecordLoginAttemptReq) {
        // 转换为 Entity
        val attempt = LoginAttemptEntity(
            tenantId = request.tenantId,
            username = request.username,
            loginType = request.loginType.code,
            success = request.success,
            failureReason = request.failureReason,
            ipAddress = request.ipAddress,
            userAgent = request.userAgent,
            deviceFingerprint = request.deviceFingerprint,
            attemptTime = OffsetDateTime.now()
        )

        // 保存到数据库
        loginAttemptStore.insert(attempt)

        logger.debug(
            "记录登录尝试: tenantId={}, username={}, success={}, ip={}",
            attempt.tenantId, attempt.username, attempt.success, attempt.ipAddress
        )
    }

    override fun isLoginBlocked(tenantId: Long?, username: String, ipAddress: String): LoginBlockResp {
        // 1. 检查用户名失败次数
        val userFailureCount = getFailureCount(
            tenantId,
            username,
            securityProperties.attemptsWindowMinutes
        )

        if (userFailureCount >= securityProperties.maxAttempts) {
            // 计算剩余锁定时间
            val remainingMinutes = calculateRemainingLockMinutes(username)
            return LoginBlockResp.blocked(
                "登录失败次数过多，账号已临时锁定",
                userFailureCount,
                remainingMinutes
            )
        }

        // 2. 检查IP失败次数
        if (securityPropertiesEnableIpCheck()) {
            val ipFailureCount = getFailureCountByIp(
                ipAddress,
                securityProperties.attemptsWindowMinutes
            )

            if (ipFailureCount >= securityProperties.maxAttempts) {
                return LoginBlockResp.blocked(
                    "该IP登录失败次数过多，已被临时限制",
                    ipFailureCount,
                    securityProperties.lockoutMinutes
                )
            }
        }

        return LoginBlockResp.notBlocked()
    }

    override fun getFailureCount(tenantId: Long?, username: String, minutes: Int): Int {
        val threshold = OffsetDateTime.now().minusMinutes(minutes.toLong())
        return loginAttemptStore.countFailedAttemptsSince(username, tenantId, threshold).toInt()
    }

    override fun getFailureCountByIp(ipAddress: String, minutes: Int): Int {
        val threshold = OffsetDateTime.now().minusMinutes(minutes.toLong())
        return loginAttemptStore.countFailedAttemptsByIpSince(ipAddress, threshold).toInt()
    }

    override fun cleanupOldAttempts(days: Int) {
        val threshold = OffsetDateTime.now().minusDays(days.toLong())
        val deleted = loginAttemptStore.deleteOldAttempts(threshold)
        logger.info("清理过期登录尝试记录: deleted={}, days={}", deleted, days)
    }

    override fun unlockAccount(tenantId: Long?, username: String) {
        // 删除该用户的所有失败记录
        val deleted = loginAttemptStore.deleteFailedAttemptsByUsername(username, tenantId)

        logger.info(
            "解除账号登录锁定: tenantId={}, username={}, deleted={}",
            tenantId, username, deleted
        )
    }

    override fun listRecentByUsername(username: String, limit: Int): List<LoginAttemptSummary> {
        // tenantId 传 null：告警可能落全局哨兵（跨租户路径），尝试行散落多租户/0，不过滤
        return loginAttemptStore.listByUsername(username, tenantId = null, limit = limit).map { it.toSummary() }
    }

    private fun LoginAttemptEntity.toSummary() = LoginAttemptSummary(
        attemptTime = attemptTime ?: OffsetDateTime.now(),
        ipAddress = ipAddress,
        userAgent = userAgent,
        success = success,
        failureReason = failureReason,
        tenantId = tenantId
    )

    override fun countFailedAttemptsByTenantSince(tenantId: Long, since: OffsetDateTime): Long {
        return loginAttemptStore.countFailedByTenantSince(tenantId, since)
    }

    /**
     * 计算剩余锁定时间（分钟）
     */
    private fun calculateRemainingLockMinutes(username: String): Int {
        // 查找最后一次失败的记录
        val lastFailure = loginAttemptStore.findLatestFailureByUsername(username)

        if (lastFailure == null || lastFailure.attemptTime == null) {
            return 0
        }

        val lockUntil = lastFailure.attemptTime!!.plusMinutes(securityProperties.lockoutMinutes.toLong())
        val now = OffsetDateTime.now()

        val remainingMinutes = java.time.Duration.between(now, lockUntil).toMinutes().toInt()
        return maxOf(0, remainingMinutes)
    }

    /**
     * 检查是否启用IP检查
     */
    private fun securityPropertiesEnableIpCheck(): Boolean {
        return securityProperties.enableIpRateLimit
    }
}
