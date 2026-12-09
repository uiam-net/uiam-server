package net.uiam.authz.domain.enums
import com.fasterxml.jackson.annotation.JsonCreator
import com.fasterxml.jackson.annotation.JsonValue


/**
 * 用户角色枚举
 *
 * 定义系统中的所有角色类型：
 * - SYSTEM_ADMIN: 系统管理员，拥有最高权限，可跨租户管理
 * - TENANT_ADMIN: 租户管理员，仅能管理本租户内的资源
 * - TENANT_USER: 普通用户，仅有基本访问权限
 *
 * @author UIAM Team
 * @since 2026-02-05
 */
enum class UserRoleEnum(val code: String, val description: String) {


    /**
     * 系统管理员
     *
     * 权限范围：
     * - 管理所有租户（创建、删除、暂停、激活）
     * - 查看全局统计数据
     * - 系统配置管理
     * - 跨租户数据查询
     */
    SYSTEM_ADMIN("system_admin", "系统管理员"),

    /**
     * 租户管理员
     *
     * 权限范围：
     * - 管理本租户内的用户
     * - 管理本租户内的角色和权限
     * - 管理本租户内的组织架构
     * - 配置本租户的应用
     * - 查看本租户统计数据
     */
    TENANT_ADMIN("tenant_admin", "租户管理员"),

    /**
     * 普通用户
     *
     * 权限范围：
     * - 基本的资源访问权限
     * - 无管理权限
     */
    TENANT_USER("tenant_user", "普通用户");

    /** 出网 wire 值（REST 标准 R2 §六.5：枚举小写；@JsonValue 单一序列化出口） */
    @JsonValue
    fun wireValue(): String = code.lowercase()

    companion object {
    @JsonCreator(mode = JsonCreator.Mode.DELEGATING)
    @JvmStatic
    fun fromWire(value: String?): UserRoleEnum? {
        if (value.isNullOrBlank()) return null
        return entries.find { it.wireValue().equals(value, ignoreCase = true) }
            ?: entries.find { it.name.equals(value, ignoreCase = true) }
    }

        /**
         * 根据代码获取角色
         */
        fun fromCode(code: String): UserRoleEnum? {
            return values().find { it.code == code }
        }

        /**
         * 检查是否为系统管理员
         */
        fun isSystemAdmin(roleCode: String?): Boolean {
            return SYSTEM_ADMIN.code == roleCode
        }

        /**
         * 检查是否为租户管理员
         */
        fun isTenantAdmin(roleCode: String?): Boolean {
            return TENANT_ADMIN.code == roleCode
        }

        /**
         * 检查是否为管理员（系统管理员或租户管理员）
         */
        fun isAdmin(roleCode: String?): Boolean {
            return isSystemAdmin(roleCode) || isTenantAdmin(roleCode)
        }
    }

    /**
     * 是否为系统管理员
     */
    fun isSystemAdmin(): Boolean = this == SYSTEM_ADMIN

    /**
     * 是否为租户管理员
     */
    fun isTenantAdmin(): Boolean = this == TENANT_ADMIN

    /**
     * 是否为管理员
     */
    fun isAdmin(): Boolean = isSystemAdmin() || isTenantAdmin()

    /**
     * 是否有管理权限（可以管理其他用户）
     */
    fun hasManagementPermission(): Boolean = isAdmin()

    /**
     * 是否可以跨租户访问
     */
    fun canCrossTenant(): Boolean = this == SYSTEM_ADMIN
}
