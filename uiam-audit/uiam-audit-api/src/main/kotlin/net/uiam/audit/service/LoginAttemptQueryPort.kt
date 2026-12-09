package net.uiam.audit.service

import java.time.OffsetDateTime

/**
 * 登录尝试流水查询 Port（employee-risk-profiling P16）。
 *
 * 风险评分在 audit 侧消费登录信号，但 security_login_attempts 的仓储在
 * authn-biz——沿项目跨模块桥接惯例：接口定义在消费方 api 模块，
 * 由持有数据的 biz 模块提供实现（IUserIdentityBindingQueryPort 同款）。
 *
 * @author UIAM Team
 * @since 2026-09-11
 */
interface LoginAttemptQueryPort {

    /**
     * 按用户名（租户内）取最近的登录尝试流水，attempt_time 降序。
     *
     * @param username 登录标识（与 security_login_attempts.username 同口径）
     * @param tenantId 租户内部 id；null 时不限租户（与仓储既有语义一致）
     * @param limit 最大条数
     */
    fun listRecentByUsername(username: String, tenantId: Long?, limit: Int = 50): List<LoginAttemptSnapshot>

    /**
     * 统计指定时间窗口内某用户名（租户内）的失败登录次数。
     */
    fun countFailedSince(username: String, tenantId: Long?, since: OffsetDateTime): Long
}

/**
 * 登录尝试快照（评分输入，内部模型非 HTTP 契约）。
 */
data class LoginAttemptSnapshot(
    val success: Boolean,
    val ipAddress: String?,
    val userAgent: String?,
    val deviceFingerprint: String?,
    val attemptTime: OffsetDateTime
)
