package net.uiam.connector.weopen

import me.chanjar.weixin.common.bean.WxOAuth2UserInfo
import me.chanjar.weixin.common.bean.oauth2.WxOAuth2AccessToken
import me.chanjar.weixin.mp.api.WxMpService
import me.chanjar.weixin.mp.api.impl.WxMpServiceHttpClientImpl
import me.chanjar.weixin.mp.config.impl.WxMpDefaultConfigImpl
import org.slf4j.LoggerFactory
import org.springframework.stereotype.Component
import net.uiam.connector.core.api.*

/**
 * 微信开放平台网站应用扫码登录 Provider
 *
 * PC 端网站内嵌二维码登录（wxLogin.js SDK）。
 * 登录模式：EMBEDDED（内嵌二维码）。
 *
 * JS SDK: https://res.wx.qq.com/connect/zh_CN/htmledition/js/wxLogin.js
 * 使用 new WxLogin({ id, appid, scope, redirect_uri, state }) 渲染二维码。
 */
@Component
class WeopenProvider : ConnectorProvider {
    private val logger = LoggerFactory.getLogger(WeopenProvider::class.java)

    override val type: ConnectorType = ConnectorType.WEOPEN
    override val configClass: Class<out ConnectorConfig> = WeopenConfig::class.java

    // 内嵌二维码登录
    override fun getLoginMode(): LoginMode = LoginMode.EMBEDDED
    override fun getEmbeddedSdkUrl(): String = "https://res.wx.qq.com/connect/zh_CN/htmledition/js/wxLogin.js"
    override fun getEmbeddedLoginParams(config: ConnectorConfig): Map<String, String> {
        val weopenConfig = config as WeopenConfig
        return mapOf(
            "appid" to weopenConfig.appId,
            "scope" to "snsapi_login",
        )
    }

    override fun getAuthorizationUrl(config: ConnectorConfig, redirectUri: String, state: String): String {
        val service = buildWxMpService(config as WeopenConfig)
        return service.oAuth2Service.buildAuthorizationUrl(redirectUri, "snsapi_login", state)
    }

    override fun exchangeToken(config: ConnectorConfig, code: String, redirectUri: String): TokenResult {
        val service = buildWxMpService(config as WeopenConfig)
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
        val service = buildWxMpService(config as WeopenConfig)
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

    private fun buildWxMpService(config: WeopenConfig): WxMpService {
        val wxConfig = WxMpDefaultConfigImpl()
        wxConfig.appId = config.appId
        wxConfig.secret = config.appSecret
        val service = WxMpServiceHttpClientImpl()
        service.wxMpConfigStorage = wxConfig
        return service
    }
}
