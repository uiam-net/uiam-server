package net.uiam.audit.domain.enums
import com.fasterxml.jackson.annotation.JsonCreator
import com.fasterxml.jackson.annotation.JsonValue


/**
 * 审计结果枚举
 *
 * @author UIAM Team
 */
enum class AuditResultEnum(val code: String, val description: String) {

    SUCCESS("SUCCESS", "成功"),
    FAILURE("FAILURE", "失败"),
    PARTIAL("PARTIAL", "部分成功");

    /** 出网 wire 值（REST 标准 R2 §六.5：枚举小写；@JsonValue 单一序列化出口） */
    @JsonValue
    fun wireValue(): String = code.lowercase()

    companion object {
    @JsonCreator(mode = JsonCreator.Mode.DELEGATING)
    @JvmStatic
    fun fromWire(value: String?): AuditResultEnum? {
        if (value.isNullOrBlank()) return null
        return entries.find { it.wireValue().equals(value, ignoreCase = true) }
            ?: entries.find { it.name.equals(value, ignoreCase = true) }
    }

        fun fromCode(code: String): AuditResultEnum? {
            return entries.find { it.code == code }
        }
    }
}
