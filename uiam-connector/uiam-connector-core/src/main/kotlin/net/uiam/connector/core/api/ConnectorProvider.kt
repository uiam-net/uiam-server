package net.uiam.connector.core.api

interface ConnectorProvider {
    val type: ConnectorType
    val configClass: Class<out ConnectorConfig>

    fun getAuthorizationUrl(config: ConnectorConfig, redirectUri: String, state: String): String
    fun exchangeToken(config: ConnectorConfig, code: String, redirectUri: String): TokenResult
    fun getUserInfo(config: ConnectorConfig, token: TokenResult): SocialUserInfo

    /**
     * code2session 登录换取社交身份（小程序 jsCode → openid/unionid；无 redirect/state 模型）。
     * 返回 null 表示该连接器不支持此登录方式（默认）。
     */
    fun code2session(config: ConnectorConfig, jsCode: String): SocialUserInfo? = null

    /**
     * 登录模式：EMBEDDED（前端内嵌二维码）或 REDIRECT（跳转第三方）
     *
     * 默认 REDIRECT，企业微信/微信等支持内嵌二维码的 Provider 覆写为 EMBEDDED。
     */
    fun getLoginMode(): LoginMode = LoginMode.REDIRECT

    /**
     * 内嵌登录 JS SDK URL
     *
     * 前端动态加载此脚本以渲染二维码。
     * 仅当 getLoginMode() == EMBEDDED 时需要提供。
     */
    fun getEmbeddedSdkUrl(): String? = null

    /**
     * 内嵌登录所需的额外参数
     *
     * 供前端 JS SDK 使用，如企业微信的 corpId/agentId，微信的 appId 等。
     * 仅当 getLoginMode() == EMBEDDED 时需要提供。
     */
    fun getEmbeddedLoginParams(config: ConnectorConfig): Map<String, String> = emptyMap()
}
