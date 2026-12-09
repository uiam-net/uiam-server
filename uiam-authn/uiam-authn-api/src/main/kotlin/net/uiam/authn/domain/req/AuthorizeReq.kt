package net.uiam.authn.domain.req

import com.fasterxml.jackson.annotation.JsonProperty
import jakarta.validation.constraints.NotBlank

/**
 * Authorize 请求
 *
 * SPA 用 access_token 换取目标应用的 authorization_code
 */
data class AuthorizeReq(
    @field:NotBlank(message = "client_id 不能为空")
    @field:JsonProperty("client_id")
    val clientId: String,

    @field:NotBlank(message = "redirect_uri 不能为空")
    @field:JsonProperty("redirect_uri")
    val redirectUri: String,

    @field:JsonProperty("scope")
    val scope: String = "openid profile",

    @field:JsonProperty("state")
    val state: String? = null,

    @field:JsonProperty("code_challenge")
    val codeChallenge: String? = null,

    @field:JsonProperty("code_challenge_method")
    val codeChallengeMethod: String? = "S256",

    @field:JsonProperty("nonce")
    val nonce: String? = null,

    @field:JsonProperty("resource")
    val resource: String? = null
)
