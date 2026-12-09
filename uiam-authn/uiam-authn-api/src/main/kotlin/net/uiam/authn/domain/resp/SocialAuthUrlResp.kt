package net.uiam.authn.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty

/**
 * 社交授权URL响应
 *
 * @author UIAM Team
 */
data class SocialAuthUrlResp(
    /** 授权URL */
    @field:JsonProperty("auth_url")
    val authUrl: String,

    /** 状态码（用于CSRF防护） */
    @field:JsonProperty("state")
    val state: String
)
