package net.uiam.authn.domain.resp

import com.fasterxml.jackson.annotation.JsonIgnore
import com.fasterxml.jackson.annotation.JsonProperty
import java.io.Serializable
import java.time.LocalDateTime

/**
 * 用户自助资料响应
 *
 * @author UIAM Team
 */
data class ProfileResp(
    @field:JsonProperty("id")
    val id: String? = null,

    @field:JsonIgnore
    val internalId: Long? = null,

    @field:JsonProperty("tenant_id")
    val tenantId: String? = null,

    @field:JsonIgnore
    val internalTenantId: Long? = null,

    @field:JsonProperty("space_id")
    val spaceId: String? = null,

    @field:JsonIgnore
    val internalSpaceId: Long? = null,

    @field:JsonProperty("username")
    val username: String? = null,

    @field:JsonProperty("display_name")
    val displayName: String? = null,

    @field:JsonProperty("email")
    val email: String? = null,

    @field:JsonProperty("phone")
    val phone: String? = null,

    @field:JsonProperty("avatar_url")
    val avatarUrl: String? = null,

    @field:JsonProperty("member_type")
    val memberType: String? = null,

    @field:JsonProperty("status")
    val status: Int? = null,

    /** 是否有密码凭证 */
    @field:JsonProperty("has_password")
    val hasPassword: Boolean = false,

    /** 是否启用 MFA */
    @field:JsonProperty("mfa_enabled")
    val mfaEnabled: Boolean = false,

    @field:JsonProperty("created_at")
    val createdAt: LocalDateTime? = null
) : Serializable {
    companion object {
        private const val serialVersionUID = 1L
    }
}
