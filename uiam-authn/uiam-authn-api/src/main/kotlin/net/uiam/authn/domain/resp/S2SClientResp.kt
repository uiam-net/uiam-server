package net.uiam.authn.domain.resp

/**
 * Token 交换响应
 *
 * RFC 8693 Token Exchange 响应
 *
 * @author UIAM Team
 * @updated 2026-07-17 P2: 增加 exchangeType + permissions（委托模式权限交集）
 */
data class TokenExchangeResp(
    /** Access Token */
    val accessToken: String,

    /** Token 类型 */
    val tokenType: String = "Bearer",

    /** 过期时间（秒） */
    val expiresIn: Long,

    /** 授予的 scope */
    val scope: String,

    /** 颁发的 Token 类型 */
    val issuedTokenType: String = "urn:ietf:params:oauth:token-type:access_token",

    /** Refresh Token (可选) */
    val refreshToken: String? = null,

    /** P2: 交换模式（impersonation / delegation），null = 未指定 */
    val exchangeType: String? = null,

    /** P2: 交集后的权限集合（delegation 模式下 app ∩ user；impersonation 模式下 = user 权限） */
    val permissions: Set<String> = emptySet(),

    /** P2: actor client_id（delegation 模式下填，用于 act claim） */
    val actorClientId: String? = null
)
