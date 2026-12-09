package net.uiam.authn.domain.enums

/**
 * 应用协议枚举（应用侧词表）
 *
 * 定义应用（authn_applications.protocol）作为接入方支持的认证协议——uiam 在该方向上充当 IdP。
 * 注意：这是"应用侧"词表，与认证源侧的 [net.uiam.protocol.enums.ProtocolTypeEnum]
 * （AuthSource 对接上游 IdP 的协议体系）是两套独立体系，刻意互不复用。
 *
 * @author UIAM Team
 */
enum class AppProtocol(
    val code: String,
    val displayName: String
) {
    /**
     * OpenID Connect：uiam 作为 OIDC IdP，launch 302 跳授权端点（带 redirect_uri/state/PKCE）
     */
    OIDC("OIDC", "OpenID Connect"),

    /**
     * SAML 2.0：uiam 作为 SAML IdP，返回 POST binding 自动提交表单
     */
    SAML("SAML", "SAML 2.0"),

    /**
     * HTTP Header/反代：模板生成 oauth2-proxy 配置 + 签名 userinfo 端点，由反代注入 X-Forwarded-User 等头
     */
    HEADER("HEADER", "HTTP Header"),

    /**
     * 链接直跳：统一入口 + 可见性管控，launch 打开配置的工作台链接（免登发生在 IM 侧，如飞书/钉钉）
     */
    LINK("LINK", "Direct Link"),

    /**
     * 内嵌 LDAP 服务器，供 Jenkins/Nextcloud 等作 LDAP 客户端直连（P3 立项预留）
     */
    LDAP_SERVER("LDAP_SERVER", "LDAP Server");

    companion object {
        fun fromCode(code: String): AppProtocol? {
            return entries.find { it.code.equals(code, ignoreCase = true) }
        }
    }
}
