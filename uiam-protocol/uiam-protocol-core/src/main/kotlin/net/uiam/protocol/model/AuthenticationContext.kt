package net.uiam.protocol.model

import java.time.LocalDateTime

/**
 * 认证请求上下文
 *
 * 封装认证请求的通用信息
 *
 * @author UIAM Team
 */
data class AuthenticationContext(
    /**
     * 协议类型
     */
    val protocolType: net.uiam.protocol.enums.ProtocolTypeEnum,

    /**
     * 客户端 ID（OAuth2/OIDC）
     */
    val clientId: String? = null,

    /**
     * 用户名
     */
    val username: String? = null,

    /**
     * 密码
     */
    val password: String? = null,

    /**
     * 租户编码
     */
    val tenantCode: String? = null,

    /**
     * 租户 ID
     */
    val tenantId: Long? = null,

    /**
     * 用户 ID
     */
    val userId: Long? = null,

    /**
     * 请求的 Scope
     */
    val scopes: Set<String> = emptySet(),

    /**
     * 重定向 URI
     */
    val redirectUri: String? = null,

    /**
     * State 参数
     */
    val state: String? = null,

    /**
     * Nonce 参数（OIDC）
     */
    val nonce: String? = null,

    /**
     * 响应类型
     */
    val responseType: String? = null,

    /**
     * 授权类型
     */
    val grantType: String? = null,

    /**
     * 客户端 IP
     */
    val clientIp: String? = null,

    /**
     * User Agent
     */
    val userAgent: String? = null,

    /**
     * 认证时间
     */
    val authenticationTime: LocalDateTime = LocalDateTime.now(),

    /**
     * 会话 ID
     */
    val sessionId: String? = null,

    /**
     * 额外参数
     */
    val additionalParameters: Map<String, Any> = emptyMap()
)
