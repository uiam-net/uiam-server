package net.uiam.authn.domain.resp

/**
 * 刷新 Token 响应
 *
 * @author UIAM Team
 * @since 2025-02-07
 */
data class RefreshTokenResp(
    /** 新的 Access Token */
    val accessToken: String,

    /** 新的 Refresh Token */
    val refreshToken: String,

    /** Token 类型 */
    val tokenType: String = "Bearer",

    /** 过期时间（秒） */
    val expiresIn: Long
)
