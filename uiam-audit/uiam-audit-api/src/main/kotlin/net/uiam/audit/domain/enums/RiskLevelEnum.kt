package net.uiam.audit.domain.enums
import com.fasterxml.jackson.annotation.JsonCreator
import com.fasterxml.jackson.annotation.JsonValue


/**
 * 风险等级枚举
 *
 * @author UIAM Team
 */
enum class RiskLevelEnum(val code: String, val description: String, val priority: Int) {

    LOW("LOW", "低风险", 1),
    MEDIUM("MEDIUM", "中风险", 2),
    HIGH("HIGH", "高风险", 3),
    CRITICAL("CRITICAL", "严重", 4);

    /** 出网 wire 值（REST 标准 R2 §六.5：枚举小写；@JsonValue 单一序列化出口） */
    @JsonValue
    fun wireValue(): String = code.lowercase()

    companion object {
    @JsonCreator(mode = JsonCreator.Mode.DELEGATING)
    @JvmStatic
    fun fromWire(value: String?): RiskLevelEnum? {
        if (value.isNullOrBlank()) return null
        return entries.find { it.wireValue().equals(value, ignoreCase = true) }
            ?: entries.find { it.name.equals(value, ignoreCase = true) }
    }

        fun fromCode(code: String): RiskLevelEnum? {
            return entries.find { it.code == code }
        }
    }
}
