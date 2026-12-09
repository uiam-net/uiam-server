package net.uiam.authz.domain.enums
import com.fasterxml.jackson.annotation.JsonCreator
import com.fasterxml.jackson.annotation.JsonValue


/**
 * 数据范围枚举（ALL / DEPT_AND_SUB / DEPT / SELF / CUSTOM 五级）
 *
 * @author UIAM Team
 * @since 1.0.0
 */
enum class DataScopeEnum(val level: Int) {

    /**
     * 全部数据
     */
    ALL(1),

    /**
     * 本部门及子部门
     */
    DEPT_AND_SUB(2),

    /**
     * 仅本部门
     */
    DEPT_ONLY(3),

    /**
     * 仅本人
     */
    SELF(4),

    /**
     * 自定义数据范围（指定部门）
     */
    CUSTOM(5);

    /** 出网 wire 值（REST 标准 R2 §六.5：枚举小写；@JsonValue 单一序列化出口） */
    @JsonValue
    fun wireValue(): String = name.lowercase()

    companion object {
    @JsonCreator(mode = JsonCreator.Mode.DELEGATING)
    @JvmStatic
    fun fromWire(value: String?): DataScopeEnum? {
        if (value.isNullOrBlank()) return null
        return entries.find { it.wireValue().equals(value, ignoreCase = true) }
            ?: entries.find { it.name.equals(value, ignoreCase = true) }
    }

        /**
         * 从整数值获取数据范围
         */
        fun fromInt(value: Int?): DataScopeEnum? {
            return entries.find { it.level == value }
        }

        /**
         * 从字符串解析数据范围
         */
        fun fromString(value: String?): DataScopeEnum? {
            return entries.find { it.name.equals(value, ignoreCase = true) }
        }
    }
}
