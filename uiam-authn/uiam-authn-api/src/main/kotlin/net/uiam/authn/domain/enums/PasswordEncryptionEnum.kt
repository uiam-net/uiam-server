package net.uiam.authn.domain.enums
import com.fasterxml.jackson.annotation.JsonCreator
import com.fasterxml.jackson.annotation.JsonValue


/**
 * 密码加密方法枚举
 */
enum class PasswordEncryptionEnum(val value: String) {

    ARGON2I("Argon2i"),
    ARGON2ID("Argon2id"),
    ARGON2D("Argon2d"),
    SHA1("SHA1"),
    SHA256("SHA256"),
    MD5("MD5"),
    BCRYPT("Bcrypt");

    /** 出网 wire 值（REST 标准 R2 §六.5：枚举小写；@JsonValue 单一序列化出口） */
    @JsonValue
    fun wireValue(): String = name.lowercase()

    companion object {
    @JsonCreator(mode = JsonCreator.Mode.DELEGATING)
    @JvmStatic
    fun fromWire(value: String?): PasswordEncryptionEnum? {
        if (value.isNullOrBlank()) return null
        return entries.find { it.wireValue().equals(value, ignoreCase = true) }
            ?: entries.find { it.name.equals(value, ignoreCase = true) }
    }
    }
}
