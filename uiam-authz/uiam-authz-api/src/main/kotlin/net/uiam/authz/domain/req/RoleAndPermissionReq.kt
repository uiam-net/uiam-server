package net.uiam.authz.domain.req

import com.fasterxml.jackson.annotation.JsonProperty

import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.Size
import net.uiam.authz.domain.enums.DataScopeEnum

/**
 * 为角色分配权限请求
 *
 * @author UIAM Team
 */
data class AssignPermissionsReq(
    /** 权限ID列表 */
    @field:JsonProperty("permission_ids")
    val permissionIds: List<String>
)

/**
 * 为用户分配角色请求
 *
 * @author UIAM Team
 */
data class AssignUserRolesReq(
    /** 角色ID列表 */
    @field:JsonProperty("role_ids")
    val roleIds: List<String>
)

/**
 * 为角色添加用户请求
 *
 * POST /admv1/roles/{roleId}/users 的请求体
 */
data class AddUsersToRoleReq(
    /** 用户ID列表 */
    @field:JsonProperty("user_ids")
    val userIds: List<String>
)

/**
 * 租户管理员创建角色请求（简化版）
 *
 * @author UIAM Team
 * @since 2026-02-05
 */
data class RoleCreateReq(
    /**
     * 角色代码（唯一标识）
     */
    @field:NotBlank(message = "角色代码不能为空")
    @field:Size(min = 3, max = 50, message = "角色代码长度必须在3-50字符之间")
    @field:JsonProperty("code")
    val code: String,

    /**
     * 角色名称
     */
    @field:NotBlank(message = "角色名称不能为空")
    @field:Size(min = 2, max = 50, message = "角色名称长度必须在2-50字符之间")
    @field:JsonProperty("name")
    val name: String,

    /**
     * 角色描述
     */
    @field:JsonProperty("description")
    val description: String? = null,

    /**
     * 权限ID列表
     */
    @field:JsonProperty("permission_ids")
    val permissionIds: List<String>? = null,

    /**
     * 父角色 uuid（RBAC1 继承链；NULL=根角色）
     */
    @field:JsonProperty("parent_role_uuid")
    val parentRoleUuid: String? = null,

    /**
     * 持有主体数上限（RBAC2 基数约束；NULL=不限；只计直接分配）
     */
    @field:JsonProperty("max_members")
    val maxMembers: Int? = null,

    /**
     * 数据权限范围（wire 值小写枚举：all/dept_and_sub/dept_only/self/custom；缺省 all）
     */
    @field:JsonProperty("data_scope")
    val dataScope: DataScopeEnum? = null,

    /**
     * 自定义数据权限-组织 uuid 列表（仅 data_scope=custom 使用）
     */
    @field:JsonProperty("data_scope_org_ids")
    val dataScopeOrgIds: List<String>? = null,
)

/**
 * 租户管理员更新角色请求（简化版）
 *
 * @author UIAM Team
 * @since 2026-02-05
 */
data class UpdateRoleReqSimple(
    /**
     * 角色名称
     */
    @field:Size(min = 2, max = 50, message = "角色名称长度必须在2-50字符之间")
    @field:JsonProperty("name")
    val name: String? = null,

    /**
     * 角色描述
     */
    @field:JsonProperty("description")
    val description: String? = null,

    /**
     * 父角色 uuid（RBAC1 继承链）三态：
     * 字段缺省（null）=保持不变；空串（""）=解绑为根角色；非空=改绑到该 uuid
     */
    @field:JsonProperty("parent_role_uuid")
    val parentRoleUuid: String? = null,

    /**
     * 持有主体数上限（RBAC2 基数）三态：
     * 字段缺省（null）=保持不变；负数=清除限制（不限）；正数=设置上限
     */
    @field:JsonProperty("max_members")
    val maxMembers: Int? = null,

    /**
     * 数据权限范围三态：字段缺省（null）=保持不变；否则设置为该范围
     * （wire 值小写枚举：all/dept_and_sub/dept_only/self/custom）
     */
    @field:JsonProperty("data_scope")
    val dataScope: DataScopeEnum? = null,

    /**
     * 自定义数据权限-组织 uuid 列表（仅 data_scope=custom 使用；随 data_scope 一并生效）
     */
    @field:JsonProperty("data_scope_org_ids")
    val dataScopeOrgIds: List<String>? = null,
)
