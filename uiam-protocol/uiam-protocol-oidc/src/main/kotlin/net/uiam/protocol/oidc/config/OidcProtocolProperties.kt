package net.uiam.protocol.oidc.config

import net.uiam.protocol.config.AbstractProtocolConfig
import net.uiam.protocol.enums.ProtocolTypeEnum
import org.springframework.boot.context.properties.ConfigurationProperties

/**
 * OIDC 协议配置属性
 *
 * @author UIAM Team
 */
@ConfigurationProperties(prefix = "uiam.protocol.oidc")
data class OidcProtocolProperties(
    /**
     * 是否启用 OIDC 协议
     */
    var enabled: Boolean = true,

    /**
     * Issuer URL
     */
    var issuerUrl: String = "http://localhost:8081",

    /**
     * Token 配置
     */
    var token: TokenProperties = TokenProperties(),

    /**
     * JWK 配置
     */
    var jwk: JwkProperties = JwkProperties(),

    /**
     * 客户端配置
     */
    var client: ClientProperties = ClientProperties(),

    /**
     * 登出配置（006：RP-initiated logout）
     */
    var logout: LogoutProperties = LogoutProperties()
)

/**
 * 登出配置（006）
 */
data class LogoutProperties(
    /**
     * end_session 成功后按 id_token_hint 撤销对应 access/refresh（jti 黑名单 + 链失效）。
     * 关闭则纯 OIDC 语义：仅结束 OP 会话，存量 token 自然过期。
     */
    var revokeTokensOnHint: Boolean = true
)

/**
 * Token 配置
 */
data class TokenProperties(
    /**
     * Access Token 有效期（秒）
     */
    var accessTokenTtl: Long = 7200,

    /**
     * Refresh Token 有效期（秒）
     */
    var refreshTokenTtl: Long = 604800,

    /**
     * Authorization Code 有效期（秒）
     */
    var authorizationCodeTtl: Long = 300,

    /**
     * ID Token 有效期（秒）
     */
    var idTokenTtl: Long = 3600,

    /**
     * Token 存储类型：jdbc 或 redis
     */
    var storageType: String = "jdbc",

    /**
     * 是否复用 Refresh Token
     */
    var reuseRefreshToken: Boolean = false
)

/**
 * JWK 配置
 */
data class JwkProperties(
    /**
     * 存储类型：database 或 file
     */
    var storageType: String = "database",

    /**
     * 密钥 ID
     */
    var keyId: String = "uiam-default-key",

    /**
     * 公钥文件位置（file 模式）
     */
    var publicKeyLocation: String? = null,

    /**
     * 私钥文件位置（file 模式）
     */
    var privateKeyLocation: String? = null,

    /**
     * 密钥算法
     */
    var algorithm: String = "RS256",

    /**
     * 密钥大小
     */
    var keySize: Int = 2048
)

/**
 * 客户端配置
 */
data class ClientProperties(
    /**
     * 是否要求 PKCE
     */
    var requirePkce: Boolean = false,

    /**
     * 是否要求授权同意
     */
    var requireConsent: Boolean = true,

    /**
     * 默认 Scope
     */
    var defaultScopes: Set<String> = setOf("openid", "profile", "email")
)

/**
 * OIDC 协议配置实现
 */
class OidcProtocolConfig(
    private val properties: OidcProtocolProperties
) : AbstractProtocolConfig(
    protocolType = ProtocolTypeEnum.OIDC,
    enabled = properties.enabled,
    name = "OpenID Connect",
    basePath = "/oauth2"
) {
    fun getProperties(): OidcProtocolProperties = properties
}
