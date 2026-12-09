package net.uiam.dept.domain.enums
import com.fasterxml.jackson.annotation.JsonCreator
import com.fasterxml.jackson.annotation.JsonValue


/**
 * 组织类型枚举
 *
 * @author UIAM Team
 * @since 1.0.0
 */
enum class OrganizationTypeEnum {

    /**
     * 公司 - 根节点，无父组织
     */
    COMPANY,

    /**
     * 部门 - 公司下的部门
     */
    DEPARTMENT,

    /**
     * 团队 - 部门下的团队
     */
    TEAM,

    /**
     * 岗位 - 具体的职位
     */
    POSITION;

    /** 出网 wire 值（REST 标准 R2 §六.5：枚举小写；@JsonValue 单一序列化出口） */
    @JsonValue
    fun wireValue(): String = name.lowercase()

    companion object {
    @JsonCreator(mode = JsonCreator.Mode.DELEGATING)
    @JvmStatic
    fun fromWire(value: String?): OrganizationTypeEnum? {
        if (value.isNullOrBlank()) return null
        return entries.find { it.wireValue().equals(value, ignoreCase = true) }
            ?: entries.find { it.name.equals(value, ignoreCase = true) }
    }

        /**
         * 从字符串解析组织类型
         */
        fun fromString(value: String?): OrganizationTypeEnum? {
            return entries.find { it.name.equals(value, ignoreCase = true) }
        }

        /**
         * 验证组织类型是否有效
         */
        fun isValid(value: String?): Boolean {
            return fromString(value) != null
        }
    }
}
