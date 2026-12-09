package net.uiam.connector.core.api

enum class ConnectorType(
    val code: String,
    val displayName: String,
    val description: String,
    val icon: String,
) {
    WECOM(code = "wecom", displayName = "企业微信", description = "企业微信 OAuth2.0 网页授权登录", icon = "wecom"),
    WEAPP(code = "weapp", displayName = "微信小程序", description = "微信小程序太阳码扫码登录", icon = "weapp"),
    WEOA(code = "weoa", displayName = "微信公众号", description = "微信公众号（服务号）网页授权登录", icon = "weoa"),
    WEOPEN(code = "weopen", displayName = "微信开放平台", description = "微信开放平台网站应用扫码登录", icon = "weopen"),
    QQ(code = "qq", displayName = "QQ", description = "QQ 互联登录", icon = "qq"),
    GITHUB(code = "github", displayName = "GitHub", description = "GitHub OAuth App 登录", icon = "github"),
    GOOGLE(code = "google", displayName = "Google", description = "Google OAuth 2.0 登录", icon = "google");

    companion object {
        fun fromCode(code: String): ConnectorType? = entries.find { it.code == code }
    }
}

/**
 * 登录模式
 *
 * EMBEDDED: 前端内嵌二维码（企业微信、微信等）
 * REDIRECT: 跳转到第三方授权页（QQ、GitHub 等）
 */
enum class LoginMode {
    EMBEDDED,
    REDIRECT,
}
