package net.uiam.authn.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty

/**
 * 社交登录响应
 *
 * @author UIAM Team
 */
data class SocialLoginResp(
    /** 访问令牌 */
    @field:JsonProperty("access_token")
    val accessToken: String,

    /** 令牌类型 */
    @field:JsonProperty("token_type")
    val tokenType: String = "Bearer",

    /** 过期时间（秒） */
    @field:JsonProperty("expires_in")
    val expiresIn: Long,

    /** 刷新令牌 */
    @field:JsonProperty("refresh_token")
    val refreshToken: String? = null,

    /** 用户信息 */
    @field:JsonProperty("user_info")
    val userInfo: UserSocialInfoResp,

    /** 是否首次登录 */
    @field:JsonProperty("is_first_login")
    val isFirstLogin: Boolean = false
)
