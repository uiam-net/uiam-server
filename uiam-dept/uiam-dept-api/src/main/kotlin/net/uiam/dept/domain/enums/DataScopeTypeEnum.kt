package net.uiam.dept.domain.enums
import com.fasterxml.jackson.annotation.JsonCreator
import com.fasterxml.jackson.annotation.JsonValue


/**
 * 数据范围类型枚举
 *
 * @author UIAM Team
 * @since 1.0.0
 */
enum class DataScopeTypeEnum {

    /**
     * 全部数据 - 可以查看所有数据
     */
    ALL,

    /**
     * 本部门及子部门 - 可以查看本部门和所有子部门的数据
     */
    DEPT_AND_SUB,

    /**
     * 本部门 - 仅能查看本部门的数据
     */
    DEPT_ONLY,

    /**
     * 仅本人 - 仅能查看自己的数据
     */
    SELF,

    /**
     * 自定义 - 自定义数据范围
     */
    CUSTOM;

    /** 出网 wire 值（REST 标准 R2 §六.5：枚举小写；@JsonValue 单一序列化出口） */
    @JsonValue
    fun wireValue(): String = name.lowercase()

    companion object {
    @JsonCreator(mode = JsonCreator.Mode.DELEGATING)
    @JvmStatic
    fun fromWire(value: String?): DataScopeTypeEnum? {
        if (value.isNullOrBlank()) return null
        return entries.find { it.wireValue().equals(value, ignoreCase = true) }
            ?: entries.find { it.name.equals(value, ignoreCase = true) }
    }

        /**
         * 从字符串解析数据范围类型
         */
        fun fromString(value: String?): DataScopeTypeEnum? {
            return entries.find { it.name.equals(value, ignoreCase = true) }
        }
    }
}
