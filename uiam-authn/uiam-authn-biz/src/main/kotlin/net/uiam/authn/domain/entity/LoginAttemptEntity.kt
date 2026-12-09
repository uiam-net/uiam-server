package net.uiam.authn.domain.entity

import net.uiam.authn.domain.enums.LoginTypeEnum
import java.time.OffsetDateTime

/**
 * 登录尝试记录实体
 *
 * 用于记录所有登录尝试（成功和失败），用于：
 * - 防暴力破解（失败次数限制）
 * - 安全审计（登录历史）
 * - 异常检测（异常登录地點、异常设备）
 *
 * @author UIAM Team
 * @since 2026-02-07
 */
data class LoginAttemptEntity(
    var id: Long? = null,

    /** 对外 UUID */
    var uuid: String? = null,

    /** 租户ID */
    var tenantId: Long? = null,

    /** 用户名（用于识别用户） */
    var username: String? = null,

    /** 登录类型 */
    var loginType: String? = LoginTypeEnum.PASSWORD.code,

    /** 是否登录成功 */
    var success: Boolean = false,

    /** 失败原因（密码错误、账号不存在、账号锁定等） */
    var failureReason: String? = null,

    /** 登录IP地址 */
    var ipAddress: String? = null,

    /** 用户代理（浏览器信息） */
    var userAgent: String? = null,

    /** 设备指纹 */
    var deviceFingerprint: String? = null,

    /** 尝试时间 */
    var attemptTime: OffsetDateTime? = null,

    /** 创建时间 */
    var createdAt: OffsetDateTime? = null
) {
    /**
     * 获取登录类型枚举
     */
    fun getLoginTypeEnum(): LoginTypeEnum? {
        return LoginTypeEnum.fromCode(loginType)
    }

    /**
     * 是否为密码登录
     */
    fun isPasswordLogin(): Boolean {
        return getLoginTypeEnum() == LoginTypeEnum.PASSWORD
    }

    /**
     * 是否为社交登录
     */
    fun isSocialLogin(): Boolean {
        return getLoginTypeEnum() == LoginTypeEnum.SOCIAL
    }

    /**
     * 判断是否在指定时间内（用于查询最近的失败记录）
     */
    fun isWithinTimeRange(minutes: Int): Boolean {
        val now = OffsetDateTime.now()
        val threshold = now.minusMinutes(minutes.toLong())
        return attemptTime?.isAfter(threshold) ?: false
    }

    companion object {
        /**
         * 失败原因常量
         */
        const val FAILURE_REASON_INVALID_CREDENTIALS = "INVALID_CREDENTIALS" // 用户名或密码错误
        const val FAILURE_REASON_ACCOUNT_NOT_FOUND = "ACCOUNT_NOT_FOUND" // 账号不存在
        const val FAILURE_REASON_ACCOUNT_LOCKED = "ACCOUNT_LOCKED" // 账号已锁定
        const val FAILURE_REASON_ACCOUNT_DISABLED = "ACCOUNT_DISABLED" // 账号已禁用
        const val FAILURE_REASON_TENANT_EXPIRED = "TENANT_EXPIRED" // 租户已过期
        const val FAILURE_REASON_TENANT_SUSPENDED = "TENANT_SUSPENDED" // 租户已暂停
        const val FAILURE_REASON_TOO_MANY_ATTEMPTS = "TOO_MANY_ATTEMPTS" // 登录尝试次数过多
        const val FAILURE_REASON_CAPTCHA_FAILED = "CAPTCHA_FAILED" // 验证码错误
        const val FAILURE_REASON_MFA_FAILED = "MFA_FAILED" // MFA验证失败
        const val FAILURE_REASON_PASSWORD_EXPIRED = "PASSWORD_EXPIRED" // 密码已过期
        const val FAILURE_REASON_UNKNOWN = "UNKNOWN" // 未知原因
    }
}
