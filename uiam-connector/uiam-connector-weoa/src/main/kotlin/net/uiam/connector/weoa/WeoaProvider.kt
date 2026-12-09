package net.uiam.connector.weoa

import me.chanjar.weixin.common.bean.WxOAuth2UserInfo
import me.chanjar.weixin.common.bean.oauth2.WxOAuth2AccessToken
import me.chanjar.weixin.mp.api.WxMpService
import me.chanjar.weixin.mp.api.impl.WxMpServiceHttpClientImpl
import me.chanjar.weixin.mp.config.impl.WxMpDefaultConfigImpl
import org.slf4j.LoggerFactory
import org.springframework.stereotype.Component
import net.uiam.connector.core.api.*

/**
 * 微信公众号（服务号）登录 Provider
 *
 * 使用微信公众号 OAuth2.0 网页授权（snsapi_userinfo）。
 * 登录模式：REDIRECT（跳转到微信授权页）。
 *
 * 注意：微信公众号网页授权只能在微信内置浏览器中使用，
 * PC 端浏览器无法使用此方式。
 */
@Component
class WeoaProvider : ConnectorProvider {
    private val logger = LoggerFactory.getLogger(WeoaProvider::class.java)

    override val type: ConnectorType = ConnectorType.WEOA
    override val configClass: Class<out ConnectorConfig> = WeoaConfig::class.java

    // 公众号网页授权为 redirect 模式
    override fun getLoginMode(): LoginMode = LoginMode.REDIRECT

    override fun getAuthorizationUrl(config: ConnectorConfig, redirectUri: String, state: String): String =
        buildAuthorizationUrl(config as WeoaConfig, redirectUri, state, SCOPE_USERINFO)

    /**
     * 授权 URL 构建（scope 变体，task-8 / spec §8 P2）：
     * - `snsapi_userinfo`：弹出授权页，用户同意后可取昵称头像（默认，登录语义不变）；
     * - `snsapi_base`：静默授权，无 consent 界面只取 openid——供托管页与 portal
     *   链接做"识别即登录"（openid 级静默识别）。
     */
    fun buildAuthorizationUrl(config: WeoaConfig, redirectUri: String, state: String, scope: String): String {
        val service = buildWxMpService(config)
        return service.oAuth2Service.buildAuthorizationUrl(redirectUri, scope, state)
    }

    override fun exchangeToken(config: ConnectorConfig, code: String, redirectUri: String): TokenResult {
        val service = buildWxMpService(config as WeoaConfig)
        val accessToken: WxOAuth2AccessToken = service.oAuth2Service.getAccessToken(code)
        return TokenResult(
            accessToken = accessToken.accessToken,
            refreshToken = accessToken.refreshToken,
            expiresIn = accessToken.expiresIn.toLong(),
            openId = accessToken.openId,
            unionId = accessToken.unionId,
        )
    }

    override fun getUserInfo(config: ConnectorConfig, token: TokenResult): SocialUserInfo {
        val service = buildWxMpService(config as WeoaConfig)
        val wxUserInfo: WxOAuth2UserInfo = service.oAuth2Service.getUserInfo(
            WxOAuth2AccessToken().apply {
                this.accessToken = token.accessToken
                this.openId = token.openId
                this.unionId = token.unionId
            },
            "zh_CN"
        )
        return SocialUserInfo(
            providerUserId = wxUserInfo.openid,
            unionId = wxUserInfo.unionId,
            nickname = wxUserInfo.nickname,
            avatar = wxUserInfo.headImgUrl,
            rawUserInfo = mapOf(
                "openid" to wxUserInfo.openid,
                "unionid" to wxUserInfo.unionId,
                "nickname" to wxUserInfo.nickname,
                "headimgurl" to wxUserInfo.headImgUrl,
                "sex" to wxUserInfo.sex,
                "country" to wxUserInfo.country,
                "province" to wxUserInfo.province,
                "city" to wxUserInfo.city,
            ),
        )
    }

    private fun buildWxMpService(config: WeoaConfig): WxMpService = buildWeoaWxMpService(config)

    companion object {
        /** 网页授权 scope：弹出授权页（昵称头像） */
        const val SCOPE_USERINFO = "snsapi_userinfo"

        /** 网页授权 scope：静默授权（仅 openid，识别即登录） */
        const val SCOPE_BASE = "snsapi_base"
    }
}

/**
 * 构建 WxMpService（R1 Minor 2：Provider 网页授权与事件回调验签/解密共享同一装配）。
 * token/aesKey 来自"服务器配置"，未配置时事件通道验签不可用，不影响 OAuth。
 */
internal fun buildWeoaWxMpService(config: WeoaConfig): WxMpService {
    val wxConfig = WxMpDefaultConfigImpl()
    wxConfig.appId = config.appId
    wxConfig.secret = config.appSecret
    wxConfig.token = config.token
    wxConfig.aesKey = config.aesKey
    val service = WxMpServiceHttpClientImpl()
    service.wxMpConfigStorage = wxConfig
    return service
}
