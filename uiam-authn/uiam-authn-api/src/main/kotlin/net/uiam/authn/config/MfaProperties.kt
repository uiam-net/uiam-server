package net.uiam.authn.config

import org.springframework.boot.context.properties.ConfigurationProperties
import org.springframework.stereotype.Component

/**
 * MFA配置属性
 *
 * 用于配置多因素认证相关参数：
 * - TOTP配置
 * - SMS/Email验证码配置
 * - MFA策略配置
 *
 * @author UIAM Team
 * @since 2026-02-07
 */
@Component
@ConfigurationProperties(prefix = "uiam.security.mfa")
data class MfaProperties(
    /** 是否启用MFA功能 */
    var enabled: Boolean = true,

    // ========== TOTP配置 ==========

    /** TOTP密钥长度 */
    var totpSecretSize: Int = 32,

    /** TOTP验证码长度（默认6位） */
    var totpCodeDigits: Int = 6,

    /** TOTP时间步长（秒，默认30秒） */
    var totpTimeStepSeconds: Int = 30,

    /** TOTP时间窗口（允许的时钟偏差，默认3个时间步长） */
    var totpTimeSteps: Int = 3,

    /** TOTP算法（HmacSHA1、HmacSHA256、HmacSHA512） */
    var totpAlgorithm: String = "HmacSHA1",

    /** TOTP颁发者名称 */
    var totpIssuer: String = "UIAM",

    // ========== 验证码配置 ==========

    /** 验证码长度（默认6位） */
    var codeLength: Int = 6,

    /** 验证码有效期（秒，默认5分钟） */
    var codeExpirationSeconds: Int = 300,

    /** 验证码发送频率限制（秒，默认60秒） */
    var codeRateLimitSeconds: Int = 60,

    /** 每天最大发送次数 */
    var maxSendsPerDay: Int = 10,

    // ========== 备用恢复码配置 ==========

    /** 备用恢复码数量 */
    var backupCodesCount: Int = 10,

    /** 备用恢复码长度 */
    var backupCodesLength: Int = 8,

    // ========== MFA策略配置 ==========

    /** MFA策略：OFF-关闭，OPTIONAL-可选，REQUIRED-强制 */
    var policy: String = "OPTIONAL",

    /** 跳过MFA的白名单IP列表（逗号分隔） */
    var skipMfaForIps: String = "",

    /** 记住设备天数（在此时间内同一设备无需MFA） */
    var rememberDeviceDays: Int = 30
)
