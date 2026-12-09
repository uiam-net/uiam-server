package net.uiam.metadata.attribute.domain.enums
import com.fasterxml.jackson.annotation.JsonCreator
import com.fasterxml.jackson.annotation.JsonValue


/**
 * 扩展属性类别枚举
 *
 * @description
 * 扩展属性的类别，区分普通扩展属性与标签字段
 * （LABEL = 标签字段，值类型必须是 MULTISELECT）
 *
 * @author UIAM Team
 * @since 1.0.0
 */
enum class AttributeCategoryEnum(val code: String) {

    /** 普通扩展属性 */
    CUSTOM("custom"),

    /** 标签字段 */
    LABEL("label");

    /** 出网 wire 值（REST 标准 R2 §六.5：枚举小写；@JsonValue 单一序列化出口） */
    @JsonValue
    fun wireValue(): String = code.lowercase()

    companion object {
    @JsonCreator(mode = JsonCreator.Mode.DELEGATING)
    @JvmStatic
    fun fromWire(value: String?): AttributeCategoryEnum? {
        if (value.isNullOrBlank()) return null
        return entries.find { it.wireValue().equals(value, ignoreCase = true) }
            ?: entries.find { it.name.equals(value, ignoreCase = true) }
    }

        /**
         * 从代码解析枚举（null 容忍、大小写不敏感）
         */
        fun fromCode(code: String?): AttributeCategoryEnum? =
            entries.firstOrNull { it.code == code?.lowercase() }
    }
}
