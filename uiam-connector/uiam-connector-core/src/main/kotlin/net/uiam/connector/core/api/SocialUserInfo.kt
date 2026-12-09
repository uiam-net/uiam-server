package net.uiam.connector.core.api

data class SocialUserInfo(
    val providerUserId: String,
    val unionId: String? = null,
    val nickname: String? = null,
    val avatar: String? = null,
    val email: String? = null,
    val phone: String? = null,
    val rawUserInfo: Map<String, Any?> = emptyMap(),
)
