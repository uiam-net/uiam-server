package net.uiam.authz.domain.enums
import com.fasterxml.jackson.annotation.JsonCreator
import com.fasterxml.jackson.annotation.JsonValue


/**
 * 角色状态枚举
 *
 * @author UIAM Team
 * @since 1.0.0
 */
enum class RoleStatusEnum {

    /**
     * 启用 - 正常状态
     */
    ACTIVE,

    /**
     * 禁用 - 已禁用
     */
    DISABLED;

    /** 出网 wire 值（REST 标准 R2 §六.5：枚举小写；@JsonValue 单一序列化出口） */
    @JsonValue
    fun wireValue(): String = name.lowercase()

    /**
     * 转换为整数值
     */
    fun toIntValue(): Int {
        return if (this == ACTIVE) 1 else 0
    }

    companion object {
    @JsonCreator(mode = JsonCreator.Mode.DELEGATING)
    @JvmStatic
    fun fromWire(value: String?): RoleStatusEnum? {
        if (value.isNullOrBlank()) return null
        return entries.find { it.wireValue().equals(value, ignoreCase = true) }
            ?: entries.find { it.name.equals(value, ignoreCase = true) }
    }

        /**
         * 从整数值获取状态
         */
        fun fromInt(value: Int?): RoleStatusEnum {
            return if (value == 1) ACTIVE else DISABLED
        }

        /**
         * 从字符串解析状态
         */
        fun fromString(value: String?): RoleStatusEnum? {
            return entries.find { it.name.equals(value, ignoreCase = true) }
        }
    }

    /**
     * 是否启用
     */
    fun isActive(): Boolean {
        return this == ACTIVE
    }
}
