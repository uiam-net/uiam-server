package net.uiam.authn.security

import org.springframework.stereotype.Component
import net.uiam.audit.service.LoginAttemptQueryPort
import net.uiam.audit.service.LoginAttemptSnapshot
import net.uiam.authn.repository.LoginAttemptRepository
import java.time.OffsetDateTime

/**
 * 登录尝试流水查询 Port 实现（employee-risk-profiling P16）。
 *
 * audit 侧风险评分需要 security_login_attempts 特征数据，但 audit-biz 只依赖
 * authn-api——由本类在 authn-biz 内代理 [LoginAttemptRepository] 供 Spring 装配
 * （接口在 audit-api，跨模块桥接惯例同 IUserIdentityBindingQueryPort）。
 *
 * @author UIAM Team
 * @since 2026-09-11
 */
@Component
open class LoginAttemptQueryPortImpl(
    private val repository: LoginAttemptRepository
) : LoginAttemptQueryPort {

    override fun listRecentByUsername(username: String, tenantId: Long?, limit: Int): List<LoginAttemptSnapshot> =
        repository.listByUsername(username, tenantId, limit).map {
            LoginAttemptSnapshot(
                success = it.success,
                ipAddress = it.ipAddress,
                userAgent = it.userAgent,
                deviceFingerprint = it.deviceFingerprint,
                attemptTime = it.attemptTime ?: OffsetDateTime.now()
            )
        }

    override fun countFailedSince(username: String, tenantId: Long?, since: OffsetDateTime): Long =
        repository.countFailedAttemptsSince(username, tenantId, since)
}
