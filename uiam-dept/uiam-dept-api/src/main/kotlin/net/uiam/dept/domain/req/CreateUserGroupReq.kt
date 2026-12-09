package net.uiam.dept.domain.req

import com.fasterxml.jackson.annotation.JsonProperty

import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.Size

/**
 * 创建用户组请求
 *
 * @author UIAM Team
 */
data class CreateUserGroupReq(
    /** 租户 uuid */
    @field:JsonProperty("tenant_id")
    val tenantId: String? = null,

    /** 所属空间ID */
    @field:JsonProperty("space_id")
    val spaceId: String? = null,

    /** 用户组代码 */
    @field:NotBlank(message = "用户组代码不能为空")
    @field:Size(min = 2, max = 50, message = "用户组代码长度必须在2-50字符之间")
    @field:JsonProperty("code")
    val code: String,

    /** 用户组名称 */
    @field:NotBlank(message = "用户组名称不能为空")
    @field:Size(min = 2, max = 100, message = "用户组名称长度必须在2-100字符之间")
    @field:JsonProperty("name")
    val name: String,

    /** 用户组描述 */
    @field:JsonProperty("description")
    val description: String? = null,

    /** 用户组类型：system-系统组，custom-自定义组 */
    @field:JsonProperty("type")
    val type: String? = "custom",

    /** 状态：0-禁用，1-启用 */
    @field:JsonProperty("status")
    val status: Int? = 1
)

/**
 * 更新用户组请求
 *
 * @author UIAM Team
 */
data class UpdateUserGroupReq(
    /** 用户组代码 */
    @field:Size(min = 2, max = 50, message = "用户组代码长度必须在2-50字符之间")
    @field:JsonProperty("code")
    val code: String? = null,

    /** 用户组名称 */
    @field:Size(min = 2, max = 100, message = "用户组名称长度必须在2-100字符之间")
    @field:JsonProperty("name")
    val name: String? = null,

    /** 用户组描述 */
    @field:JsonProperty("description")
    val description: String? = null,

    /** 用户组类型 */
    @field:JsonProperty("type")
    val type: String? = null,

    /** 状态 */
    @field:JsonProperty("status")
    val status: Int? = null
)

/**
 * 添加用户组成员请求
 *
 * @author UIAM Team
 */
data class AddGroupMembersReq(
    /** 用户ID列表 */
    @field:JsonProperty("user_ids")
    val userIds: List<String>,

    /** 是否设置为组长 */
    @field:JsonProperty("is_leader")
    val isLeader: Boolean = false
)

/**
 * 移除用户组成员请求
 *
 * @author UIAM Team
 */
data class RemoveGroupMembersReq(
    /** 用户ID列表 */
    @field:JsonProperty("user_ids")
    val userIds: List<String>
)

/**
 * 用户组分配角色请求
 *
 * @author UIAM Team
 */
data class AssignGroupRolesReq(
    /** 角色ID列表 */
    @field:JsonProperty("role_ids")
    val roleIds: List<String>,

    /** 空间ID（可选，用于空间级别角色分配） */
    @field:JsonProperty("space_id")
    val spaceId: String? = null
)
