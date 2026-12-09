package net.uiam.authn.domain.entity

import net.uiam.authn.domain.enums.MfaTypeEnum
import java.time.OffsetDateTime

/**
 * MFA凭证实体
 *
 * 存储用户的多因素认证配置信息：
 * - TOTP：存储密钥
 * - SMS/EMAIL：存储验证码目标信息（加密）
 * - 备用恢复码：存储恢复码列表（加密）
 *
 * @author UIAM Team
 * @since 2026-02-07
 */
data class MfaCredentialEntity(
    var id: Long? = null,

    /** 对外 UUID */
    var uuid: String? = null,

    /** 租户ID */
    var tenantId: Long? = null,

    /** 用户ID */
    var userId: Long? = null,

    /** MFA类型 */
    var type: String? = null,

    /** 密钥或目标信息（TOTP密钥、SMS手机号、EMAIL地址） */
    var secret: String? = null,

    /** 是否启用 */
    var isEnabled: Boolean = false,

    /** 是否已验证 */
    var isVerified: Boolean = false,

    /** 验证时间 */
    var verifiedAt: OffsetDateTime? = null,

    /** 最后使用时间 */
    var lastUsedAt: OffsetDateTime? = null,

    /** 备用恢复码（JSON格式，加密存储） */
    var backupCodes: String? = null,

    /** MFA名称（用于标识多个设备，如"我的iPhone"、"工作手机"） */
    var name: String? = null,

    /** 设备信息（User-Agent等） */
    var deviceInfo: String? = null,

    /** 创建时间 */
    var createdAt: OffsetDateTime? = null,

    /** 更新时间 */
    var updatedAt: OffsetDateTime? = null
) {
    /**
     * 获取MFA类型枚举
     */
    fun getMfaType(): MfaTypeEnum? {
        return MfaTypeEnum.fromCode(type)
    }

    /**
     * 是否为TOTP类型
     */
    fun isTotp(): Boolean {
        return getMfaType()?.isTotp() ?: false
    }

    /**
     * 是否为SMS类型
     */
    fun isSms(): Boolean {
        return getMfaType()?.isSms() ?: false
    }

    /**
     * 是否为Email类型
     */
    fun isEmail(): Boolean {
        return getMfaType()?.isEmail() ?: false
    }

    /**
     * 判断是否已启用
     */
    fun isActive(): Boolean {
        return isEnabled && isVerified
    }

    companion object {
        /**
         * 创建默认的TOTP凭证
         */
        fun createTotp(
            userId: Long,
            secret: String,
            name: String? = null
        ): MfaCredentialEntity {
            return MfaCredentialEntity(
                userId = userId,
                type = MfaTypeEnum.TOTP.code,
                secret = secret,
                isEnabled = true,
                isVerified = false,
                name = name
            )
        }

        /**
         * 创建SMS凭证
         */
        fun createSms(
            userId: Long,
            phoneNumber: String,
            name: String? = null
        ): MfaCredentialEntity {
            return MfaCredentialEntity(
                userId = userId,
                type = MfaTypeEnum.SMS.code,
                secret = phoneNumber, // 这里存储手机号
                isEnabled = true,
                isVerified = false,
                name = name
            )
        }

        /**
         * 创建Email凭证
         */
        fun createEmail(
            userId: Long,
            email: String,
            name: String? = null
        ): MfaCredentialEntity {
            return MfaCredentialEntity(
                userId = userId,
                type = MfaTypeEnum.EMAIL.code,
                secret = email, // 这里存储邮箱地址
                isEnabled = true,
                isVerified = false,
                name = name
            )
        }
    }
}
