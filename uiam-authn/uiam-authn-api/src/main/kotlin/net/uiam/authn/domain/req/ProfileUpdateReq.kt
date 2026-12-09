package net.uiam.authn.domain.req

import com.fasterxml.jackson.annotation.JsonProperty

/**
 * 用户资料更新请求
 *
 * 仅允许修改展示类字段，username/email/phone 需通过管理员操作
 *
 * @author UIAM Team
 */
data class ProfileUpdateReq(
    @field:JsonProperty("display_name")
    val displayName: String? = null,

    @field:JsonProperty("avatar_url")
    val avatarUrl: String? = null
)
