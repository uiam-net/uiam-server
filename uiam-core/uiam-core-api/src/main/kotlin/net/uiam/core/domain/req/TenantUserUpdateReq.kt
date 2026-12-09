package net.uiam.core.domain.req

import com.fasterxml.jackson.annotation.JsonProperty

/**
 * 租户级用户更新请求
 *
 * @author UIAM Team
 */
data class TenantUserUpdateReq(
    @field:JsonProperty("display_name")
    val displayName: String? = null,

    @field:JsonProperty("email")
    val email: String? = null,

    @field:JsonProperty("phone")
    val phone: String? = null,

    @field:JsonProperty("member_type")
    val memberType: String? = null,

    @field:JsonProperty("status")
    val status: Int? = null
)
