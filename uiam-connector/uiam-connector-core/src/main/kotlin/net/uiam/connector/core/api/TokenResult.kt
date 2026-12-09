package net.uiam.connector.core.api

data class TokenResult(
    val accessToken: String,
    val refreshToken: String? = null,
    val expiresIn: Long? = null,
    val openId: String? = null,
    val unionId: String? = null,
)
