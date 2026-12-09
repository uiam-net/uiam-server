package net.uiam.authz.domain.enums
import com.fasterxml.jackson.annotation.JsonCreator
import com.fasterxml.jackson.annotation.JsonValue


/**
 * 角色类型枚举
 *
 * @author UIAM Team
 * @since 1.0.0
 */
enum class RoleTypeEnum(val code: String, val description: String) {

    /**
     * 内置角色 - 系统预定义，不可删除和编辑
     *
     * 包括：system_admin（超级系统管理员）、tenant_admin（租户管理员）
     */
    BUILTIN("builtin", "内置角色"),

    /**
     * 自定义角色 - 用户创建的角色，可编辑和删除
     *
     * 包括：system_admin（系统管理员模板）、user（普通用户模板）及其他自定义角色
     */
    CUSTOM("custom", "自定义角色");

    /** 出网 wire 值（REST 标准 R2 §六.5：枚举小写；@JsonValue 单一序列化出口） */
    @JsonValue
    fun wireValue(): String = code.lowercase()

    companion object {
    @JsonCreator(mode = JsonCreator.Mode.DELEGATING)
    @JvmStatic
    fun fromWire(value: String?): RoleTypeEnum? {
        if (value.isNullOrBlank()) return null
        return entries.find { it.wireValue().equals(value, ignoreCase = true) }
            ?: entries.find { it.name.equals(value, ignoreCase = true) }
    }

        /**
         * 从代码解析角色类型
         *
         * @param code 角色类型代码（不区分大小写）
         * @return 对应的枚举值，如果未找到返回 null
         */
        fun fromCode(code: String?): RoleTypeEnum? {
            return code?.let { c ->
                entries.find { it.code.equals(c, ignoreCase = true) }
            }
        }

        /**
         * 从枚举名称解析角色类型（向后兼容）
         *
         * @param name 枚举名称（不区分大小写）
         * @return 对应的枚举值，如果未找到返回 null
         */
        fun fromName(name: String?): RoleTypeEnum? {
            return name?.let { n ->
                entries.find { it.name.equals(n, ignoreCase = true) }
            }
        }

        /**
         * 从字符串解析角色类型（支持 code 和 name）
         *
         * @param value 角色类型代码或名称（不区分大小写）
         * @return 对应的枚举值，如果未找到返回 null
         */
        fun fromString(value: String?): RoleTypeEnum? {
            return fromCode(value) ?: fromName(value)
        }

        /**
         * 验证角色类型是否有效
         *
         * @param value 角色类型代码或名称
         * @return 是否有效
         */
        fun isValid(value: String?): Boolean {
            return fromString(value) != null
        }
    }

    /**
     * 判断是否是内置角色
     */
    fun isBuiltin(): Boolean = this == BUILTIN

    /**
     * 判断是否是自定义角色
     */
    fun isCustom(): Boolean = this == CUSTOM
}
