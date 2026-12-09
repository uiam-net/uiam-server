package net.uiam.core.domain.resp

import com.fasterxml.jackson.annotation.JsonIgnore
import com.fasterxml.jackson.annotation.JsonProperty
import java.io.Serializable
import java.time.LocalDateTime

/**
 * 租户级用户详情响应
 *
 * 扩展 UserResp，增加关联信息（角色、空间、凭证状态）
 *
 * @author UIAM Team
 */
data class UserDetailResp(
    // ===== 基础信息 =====
    @field:JsonProperty("id")
    var id: String? = null,

    @field:JsonIgnore
    var internalId: Long? = null,

    @field:JsonProperty("tenant_id")
    var tenantId: String? = null,

    @field:JsonIgnore
    var internalTenantId: Long? = null,

    @field:JsonProperty("space_id")
    var spaceId: String? = null,

    @field:JsonIgnore
    var internalSpaceId: Long? = null,

    @field:JsonProperty("username")
    var username: String? = null,

    @field:JsonProperty("display_name")
    var displayName: String? = null,

    @field:JsonProperty("email")
    var email: String? = null,

    @field:JsonProperty("phone")
    var mobile: String? = null,

    @field:JsonProperty("avatar_url")
    var avatarUrl: String? = null,

    @field:JsonProperty("member_type")
    var memberType: String? = null,

    @field:JsonProperty("status")
    var status: Int? = null,

    @field:JsonProperty("is_primary")
    var isPrimary: Boolean? = null,

    @field:JsonProperty("external_id")
    var externalId: String? = null,

    // ===== 关联信息 =====
    /** 空间名称 */
    @field:JsonProperty("space_name")
    var spaceName: String? = null,

    /** 角色列表 */
    @field:JsonProperty("roles")
    var roles: List<RoleBriefResp>? = null,

    /** 是否有密码凭证 */
    @field:JsonProperty("has_password")
    var hasPassword: Boolean = false,

    // ===== 时间戳 =====
    @field:JsonProperty("created_at")
    var createdAt: LocalDateTime? = null,

    @field:JsonProperty("updated_at")
    var updatedAt: LocalDateTime? = null
) : Serializable {
    companion object {
        private const val serialVersionUID = 1L
    }
}

/**
 * 角色简要信息
 */
data class RoleBriefResp(
    @field:JsonProperty("id")
    val id: String? = null,

    @field:JsonIgnore
    val internalId: Long? = null,

    @field:JsonProperty("code")
    val code: String? = null,

    @field:JsonProperty("name")
    val name: String? = null
)
