package net.uiam.authn.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty

/**
 * Authorize 响应
 */
data class AuthorizeResp(
    @field:JsonProperty("redirect_url")
    val redirectUrl: String
)
