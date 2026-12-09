package net.uiam.authn.domain.enums
import com.fasterxml.jackson.annotation.JsonCreator
import com.fasterxml.jackson.annotation.JsonValue


/**
 * 登录类型枚举
 *
 * @author UIAM Team
 * @since 2026-02-07
 */
enum class LoginTypeEnum(val code: String, val description: String) {


    /**
     * 密码登录
     */
    PASSWORD("PASSWORD", "密码登录"),

    /**
     * 社交登录（微信、Google等）
     */
    SOCIAL("SOCIAL", "社交登录"),

    /**
     * SAML登录
     */
    SAML("SAML", "SAML登录"),

    /**
     * LDAP登录
     */
    LDAP("LDAP", "LDAP登录"),

    /**
     * 密码less登录（Magic Link）
     */
    PASSWORDLESS("PASSWORDLESS", "密码less登录"),

    /**
     * 短信验证码登录
     */
    SMS("SMS", "短信验证码登录"),

    /**
     * Passkey登录
     */
    PASSKEY("PASSKEY", "Passkey登录"),

    /**
     * 扫码确认登录（已登录移动端扫普通二维码确认 Web 端登录，spec §6）
     */
    QR_CONFIRM("QR_CONFIRM", "扫码确认登录");

    /** 出网 wire 值（REST 标准 R2 §六.5：枚举小写；@JsonValue 单一序列化出口） */
    @JsonValue
    fun wireValue(): String = code.lowercase()

    companion object {
    @JsonCreator(mode = JsonCreator.Mode.DELEGATING)
    @JvmStatic
    fun fromWire(value: String?): LoginTypeEnum? {
        if (value.isNullOrBlank()) return null
        return entries.find { it.wireValue().equals(value, ignoreCase = true) }
            ?: entries.find { it.name.equals(value, ignoreCase = true) }
    }

        /**
         * 从代码解析登录类型
         */
        fun fromCode(code: String?): LoginTypeEnum? {
            if (code.isNullOrBlank()) return PASSWORD
            return entries.find { it.code == code }
        }

        /**
         * 验证代码是否有效
         */
        fun isValidCode(code: String?): Boolean {
            return fromCode(code) != null
        }
    }
}
