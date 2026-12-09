package net.uiam.dept.domain.enums
import com.fasterxml.jackson.annotation.JsonCreator
import com.fasterxml.jackson.annotation.JsonValue


/**
 * 组织状态枚举
 *
 * @author UIAM Team
 * @since 1.0.0
 */
enum class OrganizationStatusEnum {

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
     * 转换为数据库存储的整数值
     */
    fun toIntValue(): Int {
        return if (this == ACTIVE) 1 else 0
    }

    companion object {
    @JsonCreator(mode = JsonCreator.Mode.DELEGATING)
    @JvmStatic
    fun fromWire(value: String?): OrganizationStatusEnum? {
        if (value.isNullOrBlank()) return null
        return entries.find { it.wireValue().equals(value, ignoreCase = true) }
            ?: entries.find { it.name.equals(value, ignoreCase = true) }
    }

        /**
         * 从组织实体获取状态
         */
        fun fromOrganization(status: Int?): OrganizationStatusEnum {
            return if (status == 1) ACTIVE else DISABLED
        }

        /**
         * 从字符串解析状态
         */
        fun fromString(value: String?): OrganizationStatusEnum? {
            return entries.find { it.name.equals(value, ignoreCase = true) }
        }
    }
}
