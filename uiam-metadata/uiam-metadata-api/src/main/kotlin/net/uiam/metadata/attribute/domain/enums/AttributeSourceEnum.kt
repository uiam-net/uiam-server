package net.uiam.metadata.attribute.domain.enums
import com.fasterxml.jackson.annotation.JsonCreator
import com.fasterxml.jackson.annotation.JsonValue


/**
 * 扩展属性来源枚举
 *
 * @description
 * 字段的产生来源
 * （TAG_MIGRATION = 存量标签迁移产生）
 *
 * @author UIAM Team
 * @since 1.0.0
 */
enum class AttributeSourceEnum(val code: String) {

    /** 用户手动创建 */
    CUSTOM("custom"),

    /** 存量标签迁移产生 */
    TAG_MIGRATION("tag_migration"),

    /** 系统内置种子（启动 ensure 产生，如 eiam 空间员工档案五属性） */
    BUILTIN("builtin");

    /** 出网 wire 值（REST 标准 R2 §六.5：枚举小写；@JsonValue 单一序列化出口） */
    @JsonValue
    fun wireValue(): String = code.lowercase()

    companion object {
    @JsonCreator(mode = JsonCreator.Mode.DELEGATING)
    @JvmStatic
    fun fromWire(value: String?): AttributeSourceEnum? {
        if (value.isNullOrBlank()) return null
        return entries.find { it.wireValue().equals(value, ignoreCase = true) }
            ?: entries.find { it.name.equals(value, ignoreCase = true) }
    }

        /**
         * 从代码解析枚举（null 容忍、大小写不敏感）
         */
        fun fromCode(code: String?): AttributeSourceEnum? =
            entries.firstOrNull { it.code == code?.lowercase() }
    }
}
