package net.uiam.authz.domain.enums
import com.fasterxml.jackson.annotation.JsonCreator
import com.fasterxml.jackson.annotation.JsonValue


/**
 * 角色来源枚举
 *
 * @author UIAM Team
 * @since 1.0.0
 */
enum class RoleSourceEnum {

    /**
     * 直接分配 - 管理员直接给用户或组织分配角色
     */
    DIRECT,

    /**
     * 组织继承 - 用户通过组织继承获得角色
     */
    ORGANIZATION;

    /** 出网 wire 值（REST 标准 R2 §六.5：枚举小写；@JsonValue 单一序列化出口） */
    @JsonValue
    fun wireValue(): String = name.lowercase()

    companion object {
    @JsonCreator(mode = JsonCreator.Mode.DELEGATING)
    @JvmStatic
    fun fromWire(value: String?): RoleSourceEnum? {
        if (value.isNullOrBlank()) return null
        return entries.find { it.wireValue().equals(value, ignoreCase = true) }
            ?: entries.find { it.name.equals(value, ignoreCase = true) }
    }

        /**
         * 从字符串解析角色来源
         */
        fun fromString(value: String?): RoleSourceEnum? {
            return entries.find { it.name.equals(value, ignoreCase = true) }
        }
    }
}
