package net.uiam.protocol.model

import java.time.LocalDateTime

/**
 * 认证结果
 *
 * 封装认证处理的结果
 *
 * @author UIAM Team
 */
data class AuthenticationResult(
    /**
     * 是否成功
     */
    val success: Boolean,

    /**
     * 用户 ID
     */
    val userId: Long? = null,

    /**
     * 用户名
     */
    val username: String? = null,

    /**
     * 租户 ID
     */
    val tenantId: Long? = null,

    /**
     * 租户编码
     */
    val tenantCode: String? = null,

    /**
     * 访问令牌
     */
    val accessToken: String? = null,

    /**
     * 刷新令牌
     */
    val refreshToken: String? = null,

    /**
     * ID Token（OIDC）
     */
    val idToken: String? = null,

    /**
     * 令牌类型
     */
    val tokenType: String = "Bearer",

    /**
     * 过期时间（秒）
     */
    val expiresIn: Long? = null,

    /**
     * 访问令牌过期时间
     */
    val accessTokenExpiresAt: LocalDateTime? = null,

    /**
     * 刷新令牌过期时间
     */
    val refreshTokenExpiresAt: LocalDateTime? = null,

    /**
     * 授权的 Scope
     */
    val scope: String? = null,

    /**
     * 重定向 URI
     */
    val redirectUri: String? = null,

    /**
     * State 参数
     */
    val state: String? = null,

    /**
     * 错误码
     */
    val errorCode: String? = null,

    /**
     * 错误描述
     */
    val errorDescription: String? = null,

    /**
     * 错误 URI
     */
    val errorUri: String? = null,

    /**
     * 认证时间
     */
    val authenticationTime: LocalDateTime = LocalDateTime.now(),

    /**
     * 会话 ID
     */
    val sessionId: String? = null,

    /**
     * 额外数据
     */
    val additionalData: Map<String, Any> = emptyMap()
) {
    companion object {
        fun success(
            userId: Long,
            username: String,
            accessToken: String,
            refreshToken: String? = null,
            idToken: String? = null,
            expiresIn: Long? = null,
            scope: String? = null,
            tenantId: Long? = null,
            tenantCode: String? = null,
            redirectUri: String? = null,
            state: String? = null
        ): AuthenticationResult {
            return AuthenticationResult(
                success = true,
                userId = userId,
                username = username,
                accessToken = accessToken,
                refreshToken = refreshToken,
                idToken = idToken,
                expiresIn = expiresIn,
                scope = scope,
                tenantId = tenantId,
                tenantCode = tenantCode,
                redirectUri = redirectUri,
                state = state
            )
        }

        fun failure(errorCode: String, errorDescription: String, errorUri: String? = null): AuthenticationResult {
            return AuthenticationResult(
                success = false,
                errorCode = errorCode,
                errorDescription = errorDescription,
                errorUri = errorUri
            )
        }
    }
}
