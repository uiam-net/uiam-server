package net.uiam.authn.config

import org.springframework.boot.context.properties.ConfigurationProperties
import org.springframework.stereotype.Component

/**
 * 登录安全配置属性
 *
 * 用于配置防暴力破解相关参数：
 * - 登录失败次数限制
 * - 锁定时间
 * - 验证码开关
 * - IP限流参数
 *
 * @author UIAM Team
 * @since 2026-02-07
 */
@Component
@ConfigurationProperties(prefix = "uiam.security.login")
data class LoginSecurityProperties(
    /** 是否启用登录失败次数限制 */
    var enableMaxAttempts: Boolean = true,

    /** 最大失败次数（同一用户名/IP） */
    var maxAttempts: Int = 5,

    /** 失败次数统计时间窗口（分钟） */
    var attemptsWindowMinutes: Int = 15,

    /** 账号锁定时间（分钟） */
    var lockoutMinutes: Int = 30,

    /** 是否启用验证码 */
    var enableCaptcha: Boolean = true,

    /** 多少次失败后显示验证码 */
    var captchaThreshold: Int = 3,

    /** 是否启用IP限流 */
    var enableIpRateLimit: Boolean = true,

    /** IP限流：每分钟最大请求次数 */
    var ipRateLimitPerMinute: Int = 10,

    /** IP限流：每小时最大请求次数 */
    var ipRateLimitPerHour: Int = 100,

    /** 是否记录所有登录尝试 */
    var recordAllAttempts: Boolean = true,

    /** 是否记录成功的登录 */
    var recordSuccessAttempts: Boolean = true,

    /** 登录历史保留天数 */
    var historyRetentionDays: Int = 90,

    /**
     * 可信反向代理 IP 列表：仅当直连对端（remoteAddr）在列表内才采信
     * X-Forwarded-For 等转发头。空列表 = 不信任任何转发头（转发头可被客户端
     * 任意伪造，审计/风控按伪造 IP 记录会被绕过）。生产部署在 nginx/网关后必须配置。
     */
    var trustedProxyIps: List<String> = emptyList(),

    /**
     * 登录会话登记 TTL（秒）：锚定 refresh token 生命周期量级而非 access TTL，
     * 否则用户靠 refresh 持续活跃时设备列表随 access 一小时即失效
     */
    var sessionTtlSeconds: Long = 43200
)
