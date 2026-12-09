package net.uiam.protocol.enums

/**
 * 协议类型枚举
 *
 * 定义 UIAM 支持的所有认证协议类型。
 * 注意：这是"认证源侧"词表（AuthSource 对接上游 IdP）；应用侧（uiam 作为下游应用的 IdP）
 * 协议词表见 [net.uiam.authn.domain.enums.AppProtocol]，两套体系刻意互不复用。
 *
 * @author UIAM Team
 */
enum class ProtocolTypeEnum(
    val code: String,
    val displayName: String,
    val description: String
) {
    /**
     * OpenID Connect 协议
     */
    OIDC("oidc", "OpenID Connect", "基于 OAuth2 的身份认证协议"),

    /**
     * OAuth 2.0 协议
     */
    OAUTH2("oauth2", "OAuth 2.0", "授权框架协议"),

    /**
     * JWT 令牌
     */
    JWT("jwt", "JWT", "JSON Web Token"),

    /**
     * SAML 2.0 协议（预留）
     */
    SAML("saml", "SAML 2.0", "安全断言标记语言协议"),

    /**
     * CAS 协议（预留）
     */
    CAS("cas", "CAS", "Central Authentication Service"),

    /**
     * LDAP 协议（预留）
     */
    LDAP("ldap", "LDAP", "轻量级目录访问协议"),

    /**
     * 表单登录
     */
    FORM("form", "Form Login", "传统表单登录");

    companion object {
        fun fromCode(code: String): net.uiam.protocol.enums.ProtocolTypeEnum? {
            return entries.find { it.code.equals(code, ignoreCase = true) }
        }
    }
}
