package net.uiam.authn.domain.enums
import com.fasterxml.jackson.annotation.JsonCreator
import com.fasterxml.jackson.annotation.JsonValue


/**
 * MFA类型枚举
 *
 * 定义支持的多因素认证类型
 *
 * @author UIAM Team
 * @since 2026-02-07
 */
enum class MfaTypeEnum(val code: String, val description: String) {


    /**
     * TOTP（Time-based One-Time Password）
     * 基于时间的一次性密码（如Google Authenticator）
     */
    TOTP("TOTP", "时间口令（Google Authenticator等）"),

    /**
     * SMS短信验证码
     */
    SMS("SMS", "短信验证码"),

    /**
     * Email邮件验证码
     */
    EMAIL("EMAIL", "邮件验证码"),

    /**
     * 备用恢复码
     */
    BACKUP_CODE("BACKUP_CODE", "备用恢复码");

    /** 出网 wire 值（REST 标准 R2 §六.5：枚举小写；@JsonValue 单一序列化出口） */
    @JsonValue
    fun wireValue(): String = code.lowercase()

    companion object {
    @JsonCreator(mode = JsonCreator.Mode.DELEGATING)
    @JvmStatic
    fun fromWire(value: String?): MfaTypeEnum? {
        if (value.isNullOrBlank()) return null
        return entries.find { it.wireValue().equals(value, ignoreCase = true) }
            ?: entries.find { it.name.equals(value, ignoreCase = true) }
    }

        /**
         * 从代码解析MFA类型
         */
        fun fromCode(code: String?): MfaTypeEnum? {
            if (code.isNullOrBlank()) return null
            return entries.find { it.code == code }
        }

        /**
         * 验证代码是否有效
         */
        fun isValidCode(code: String?): Boolean {
            return fromCode(code) != null
        }
    }

    /**
     * 是否为TOTP类型
     */
    fun isTotp(): Boolean = this == TOTP

    /**
     * 是否为SMS类型
     */
    fun isSms(): Boolean = this == SMS

    /**
     * 是否为Email类型
     */
    fun isEmail(): Boolean = this == EMAIL

    /**
     * 是否需要预先配置密钥/目标信息
     */
    fun requiresConfiguration(): Boolean {
        return when (this) {
            TOTP -> true  // 需要生成和保存密钥
            SMS -> false // 直接发送到手机号
            EMAIL -> false // 直接发送到邮箱
            BACKUP_CODE -> false
        }
    }
}
