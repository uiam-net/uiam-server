package net.uiam.core.domain.resp

import jakarta.validation.constraints.Email
import jakarta.validation.constraints.Max
import jakarta.validation.constraints.Min

/**
 * 密码策略配置
 */
data class PasswordPolicyConfig(
    @field:Min(value = 1, message = "密码最小长度必须大于0")
    @field:Max(value = 128, message = "密码最小长度不能超过128")
    val minLength: Int = 8,

    @field:Min(value = 1, message = "密码最大长度必须大于0")
    @field:Max(value = 256, message = "密码最大长度不能超过256")
    val maxLength: Int = 128,

    val requireUppercase: Boolean = true,
    val requireLowercase: Boolean = true,
    val requireDigit: Boolean = true,
    val requireSpecial: Boolean = false,

    @field:Min(value = 0, message = "密码历史次数不能小于0")
    @field:Max(value = 24, message = "密码历史次数不能超过24")
    val historyCount: Int = 5,

    @field:Min(value = 0, message = "密码过期天数不能小于0")
    @field:Max(value = 3650, message = "密码过期天数不能超过3650")
    val expireDays: Int = 0,

    @field:Min(value = 0, message = "密码过期提醒天数不能小于0")
    @field:Max(value = 365, message = "密码过期提醒天数不能超过365")
    val expireReminderDays: Int = 7,

    val forbidUsername: Boolean = true,
    val forbidCommon: Boolean = true,
)

/**
 * 登录风控策略配置
 */
data class LoginRiskPolicyConfig(
    val enableMaxAttempts: Boolean = true,

    @field:Min(value = 1, message = "最大失败次数必须大于0")
    @field:Max(value = 100, message = "最大失败次数不能超过100")
    val maxAttempts: Int = 5,

    @field:Min(value = 1, message = "失败统计窗口必须大于0")
    @field:Max(value = 1440, message = "失败统计窗口不能超过1440分钟")
    val attemptsWindowMinutes: Int = 15,

    @field:Min(value = 0, message = "锁定时长不能小于0")
    @field:Max(value = 10080, message = "锁定时长不能超过10080分钟")
    val lockoutMinutes: Int = 30,

    val enableCaptcha: Boolean = true,

    @field:Min(value = 1, message = "验证码触发阈值必须大于0")
    @field:Max(value = 100, message = "验证码触发阈值不能超过100")
    val captchaThreshold: Int = 3,

    val enableIpRateLimit: Boolean = true,

    @field:Min(value = 1, message = "每分钟 IP 限流阈值必须大于0")
    @field:Max(value = 10000, message = "每分钟 IP 限流阈值不能超过10000")
    val ipRateLimitPerMinute: Int = 10,

    @field:Min(value = 1, message = "每小时 IP 限流阈值必须大于0")
    @field:Max(value = 100000, message = "每小时 IP 限流阈值不能超过100000")
    val ipRateLimitPerHour: Int = 100,
)

/**
 * MFA 策略配置
 */
data class MfaPolicyConfig(
    val enabled: Boolean = false,
    val enforceForAdmins: Boolean = false,
    val enforceForAllUsers: Boolean = false,
    val allowedTypes: List<String> = listOf("totp"),
    val defaultType: String? = "totp",
)

/**
 * 会话策略配置
 */
data class SessionPolicyConfig(
    @field:Min(value = -1, message = "最大并发会话数不能小于-1")
    @field:Max(value = 1000, message = "最大并发会话数不能超过1000")
    val maxConcurrentSessions: Int = 10,

    val allowRememberMe: Boolean = true,

    @field:Min(value = 0, message = "记住我有效期不能小于0")
    @field:Max(value = 31536000, message = "记住我有效期不能超过31536000秒")
    val rememberMeValidSeconds: Int = 2592000,

    @field:Min(value = 0, message = "会话有效期不能小于0")
    @field:Max(value = 31536000, message = "会话有效期不能超过31536000秒")
    val sessionValidSeconds: Int = 28800,

    @field:Min(value = 1, message = "验证码有效时间必须大于0")
    @field:Max(value = 60, message = "验证码有效时间不能超过60分钟")
    val verifyCodeValidMinutes: Int = 5,
)

/**
 * 覆盖策略配置
 */
data class OverridePolicyConfig(
    val allowSpaceOverridePasswordPolicy: Boolean = true,
    val allowSpaceOverrideLoginRiskPolicy: Boolean = true,
    val allowSpaceOverrideSessionPolicy: Boolean = true,
)

/**
 * 通知策略配置
 */
data class NotificationPolicyConfig(
    val enabled: Boolean = true,

    @field:Email(message = "安全通知邮箱格式不正确")
    val securityNoticeEmail: String? = null,

    val notifyOnHighRiskLogin: Boolean = true,
    val notifyOnLockout: Boolean = true,
)
