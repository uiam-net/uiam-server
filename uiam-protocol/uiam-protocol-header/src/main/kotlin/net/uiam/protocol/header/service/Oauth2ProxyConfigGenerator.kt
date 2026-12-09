package net.uiam.protocol.header.service

/**
 * Header 协议接入配置（app-protocol-adapter task-7）
 *
 * [Oauth2ProxyConfigGenerator.generate] 的入参 DTO：部署方为某个应用接入
 * oauth2-proxy（Header 消费形态）时所需的 UIAM 侧 IdP 信息。
 *
 * @property issuer       UIAM issuer URL（oauth2-proxy 的 oidc_issuer_url）
 * @property clientId     该应用在 UIAM 注册的 OAuth2 client_id
 * @property clientSecret 该应用在 UIAM 注册的 client secret
 * @property cookieSecret oauth2-proxy cookie 加密密钥（部署侧生成保管，UIAM 不落库）
 * @property redirectUrl  oauth2-proxy 回调地址（可选，如 https://app/oauth2/callback）
 * @property emailDomains 限制的邮箱域名白名单（可选；不配置则不输出 email_domains 行）
 * @property scope        授权 scope（默认 openid profile email）
 */
data class HeaderLaunchConfig(
    val issuer: String,
    val clientId: String,
    val clientSecret: String,
    val cookieSecret: String,
    val redirectUrl: String? = null,
    val emailDomains: List<String>? = null,
    val scope: String = "openid profile email"
)

/**
 * oauth2-proxy 配置生成器（app-protocol-adapter task-7）
 *
 * 根据应用接入信息生成可直接粘贴的 oauth2-proxy YAML 配置片段。
 * Header 是 UIAM 作为 OIDC IdP 的消费形态，因此 provider 固定为 oidc，
 * UIAM 不引入 oauth2-proxy 专有协议类型。
 */
class Oauth2ProxyConfigGenerator {

    /**
     * 生成可粘贴的 oauth2-proxy YAML 配置
     *
     * 可选配置（redirectUrl/emailDomains）仅在配置时输出对应行，避免生成无效键。
     */
    fun generate(app: HeaderLaunchConfig): String = buildString {
        appendLine("# oauth2-proxy 配置片段（由 UIAM Header 协议生成，可直接粘贴）")
        appendLine("provider: \"oidc\"")
        appendLine("oidc_issuer_url: ${quoted(app.issuer)}")
        appendLine("client_id: ${quoted(app.clientId)}")
        appendLine("client_secret: ${quoted(app.clientSecret)}")
        appendLine("scope: ${quoted(app.scope)}")
        app.redirectUrl?.let { appendLine("redirect_url: ${quoted(it)}") }
        appendLine("cookie_secret: ${quoted(app.cookieSecret)}")
        app.emailDomains?.takeIf { it.isNotEmpty() }?.let { domains ->
            appendLine("email_domains:")
            domains.forEach { domain -> appendLine("  - $domain") }
        }
    }

    private companion object {
        /**
         * YAML 双引号标量：转义反斜杠与双引号，防止凭据/URL 中的特殊字符破坏配置结构
         */
        fun quoted(value: String): String =
            "\"" + value.replace("\\", "\\\\").replace("\"", "\\\"") + "\""
    }
}
