package net.uiam.dept.domain.resp

import com.fasterxml.jackson.annotation.JsonIgnore
import com.fasterxml.jackson.annotation.JsonProperty

import java.io.Serializable
import java.time.LocalDateTime

/**
 * 用户组响应 DTO
 *
 * @author UIAM Team
 */
data class UserGroupResp(
    /** 用户组ID */
    @field:JsonProperty("id")
    val id: String? = null,

    /** 内部数据库主键 */
    @field:JsonIgnore
    val internalId: Long? = null,

    /** 租户ID */
    @field:JsonProperty("tenant_id")
    val tenantId: String? = null,

    /** 内部租户主键 */
    @field:JsonIgnore
    val internalTenantId: Long? = null,

    /** 用户组代码 */
    @field:JsonProperty("code")
    val code: String? = null,

    /** 用户组名称 */
    @field:JsonProperty("name")
    val name: String? = null,

    /** 用户组描述 */
    @field:JsonProperty("description")
    val description: String? = null,

    /** 用户组类型 */
    @field:JsonProperty("type")
    val type: String? = null,

    /** 成员数量 */
    @field:JsonProperty("member_count")
    val memberCount: Int = 0,

    /** 角色数量 */
    @field:JsonProperty("role_count")
    val roleCount: Int = 0,

    /** 创建时间 */
    @field:JsonProperty("created_at")
    val createdAt: LocalDateTime? = null
) : Serializable {
    companion object {
        private const val serialVersionUID = 1L
    }
}

/**
 * 用户组成员响应 DTO
 *
 * @author UIAM Team
 */
data class UserGroupMemberResp(
    /** 关联ID */
    @field:JsonProperty("id")
    val id: String? = null,

    /** 内部关联主键 */
    @field:JsonIgnore
    val internalId: Long? = null,

    /** 用户组ID */
    @field:JsonProperty("user_group_id")
    val userGroupId: String? = null,

    /** 内部用户组主键 */
    @field:JsonIgnore
    val internalUserGroupId: Long? = null,

    /** 用户ID */
    @field:JsonProperty("user_id")
    val userId: String? = null,

    /** 内部用户主键 */
    @field:JsonIgnore
    val internalUserId: Long? = null,

    /** 用户名 */
    @field:JsonProperty("user_name")
    val userName: String? = null,

    /** 用户显示名称 */
    @field:JsonProperty("user_display_name")
    val userDisplayName: String? = null,

    /** 是否为组长 */
    @field:JsonProperty("is_leader")
    val isLeader: Boolean? = null,

    /** 加入时间 */
    @field:JsonProperty("joined_at")
    val joinedAt: LocalDateTime? = null
) : Serializable {
    companion object {
        private const val serialVersionUID = 1L
    }
}
