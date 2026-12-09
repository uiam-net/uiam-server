package net.uiam.metadata.attribute.domain.enums
import com.fasterxml.jackson.annotation.JsonCreator
import com.fasterxml.jackson.annotation.JsonValue


/**
 * 扩展属性值类型枚举
 *
 * @description
 * 扩展属性支持的数据类型
 * （DATE 存 ISO yyyy-MM-dd 字符串）
 *
 * @author UIAM Team
 * @since 1.0.0
 */
enum class AttributeValueTypeEnum(val code: String) {

    /** 文本 */
    TEXT("text"),

    /** 数字 */
    NUMBER("number"),

    /** 日期（ISO yyyy-MM-dd 字符串） */
    DATE("date"),

    /** 单选 */
    SELECT("select"),

    /** 多选 */
    MULTISELECT("multiselect");

    /** 出网 wire 值（REST 标准 R2 §六.5：枚举小写；@JsonValue 单一序列化出口） */
    @JsonValue
    fun wireValue(): String = code.lowercase()

    companion object {
    @JsonCreator(mode = JsonCreator.Mode.DELEGATING)
    @JvmStatic
    fun fromWire(value: String?): AttributeValueTypeEnum? {
        if (value.isNullOrBlank()) return null
        return entries.find { it.wireValue().equals(value, ignoreCase = true) }
            ?: entries.find { it.name.equals(value, ignoreCase = true) }
    }

        /**
         * 从代码解析枚举（null 容忍、大小写不敏感）
         */
        fun fromCode(code: String?): AttributeValueTypeEnum? =
            entries.firstOrNull { it.code == code?.lowercase() }
    }

    /**
     * 是否是选项型（SELECT / MULTISELECT 需要维护选项列表）
     */
    val isOptionBased: Boolean get() = this == SELECT || this == MULTISELECT
}
