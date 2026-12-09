package net.uiam.authz.domain.entity

import net.uiam.authz.domain.enums.RoleTypeEnum
import java.time.OffsetDateTime

/**
 * 角色实体
 *
 * @author UIAM Team
 * @since 2026-02-05
 */
data class RoleEntity(
    var id: Long? = null,

    var uuid: String? = null,

    /** 租户ID */
    var tenantId: Long? = null,

    /** 角色代码 */
    var code: String? = null,

    /** 角色名称 */
    var name: String? = null,

    /** 角色描述 */
    var description: String? = null,

    /**
     * 角色类型（小写）
     *
     * 存储值：builtin（内置角色）、custom（自定义角色）
     */
    var type: String = "custom",

    /**
     * 角色级别
     *
     * 用于权限继承和优先级判断：
     * - 9999: 超级管理员（拥有所有权限）
     * - 999: 系统管理员
     * - 100: 租户管理员
     * - 1: 普通用户
     */
    var level: Int = 1,

    /**
     * 父角色内部ID（RBAC1 单父树）
     *
     * 子角色继承父角色（及全部祖先）的权限与 scope；NULL=根角色。
     * 应用层防环 + 深度上限（见 RoleHierarchyExpander）。
     */
    var parentRoleId: Long? = null,

    /**
     * 持有主体数上限（RBAC2 基数约束）
     *
     * null=不限；只计直接分配的 USER+MACHINE（组织/组继承不计入）。
     * 分配通道写入前校验（[net.uiam.authz.engine.SodConstraintService]）。
     */
    var maxMembers: Int? = null,

    /**
     * 权限范围
     *
     * system - 拥有所有权限（系统管理员）
     * tenant - 拥有租户+空间权限（租户管理员）
     * space  - 拥有空间权限（空间管理员）
     * null   - 需要通过 role_permissions 表显式绑定权限
     */
    var allPermissionsScope: String? = null,

    /** 是否内置角色 */
    var isBuiltin: Boolean = false,

    /** 状态：0-禁用，1-启用 */
    var status: Int = 1,

    /** 删除时间 */
    var deletedAt: OffsetDateTime? = null,

    /** 创建时间 */
    var createdAt: OffsetDateTime? = null,

    /** 更新时间 */
    var updatedAt: OffsetDateTime? = null
) {
    /**
     * 获取角色类型枚举
     */
    fun getRoleTypeEnum(): RoleTypeEnum {
        return RoleTypeEnum.fromCode(type) ?: RoleTypeEnum.CUSTOM
    }

    /**
     * 设置角色类型（使用枚举）
     */
    fun setRoleType(roleType: RoleTypeEnum) {
        this.type = roleType.code
        this.isBuiltin = roleType.isBuiltin()
    }

    /**
     * 是否为系统内置角色
     */
    fun isSystemRole(): Boolean = isBuiltin

    /**
     * 是否拥有 scope 级别权限（非显式绑定）
     */
    fun hasScope(): Boolean = !allPermissionsScope.isNullOrEmpty()

    /**
     * 是否为系统级 scope（拥有所有权限）
     */
    fun isSystemScope(): Boolean = allPermissionsScope == "system"

    /**
     * 是否可以删除（非内置角色可删除）
     */
    fun canDelete(): Boolean = !isBuiltin

    /**
     * 是否启用
     */
    fun isEnabled(): Boolean = status == 1 && deletedAt == null

    /**
     * 是否已删除
     */
    fun isDeleted(): Boolean = deletedAt != null
}
