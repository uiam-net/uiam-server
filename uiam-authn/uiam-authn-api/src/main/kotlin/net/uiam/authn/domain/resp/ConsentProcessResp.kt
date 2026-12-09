package net.uiam.authn.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty

/**
 * 用户授权同意处理响应
 */
data class ConsentProcessResp(
    @field:JsonProperty("success")
    val success: Boolean = true,

    @field:JsonProperty("status")
    val status: String,

    @field:JsonProperty("redirect_url")
    val redirectUrl: String? = null
)
