package net.uiam.connector.weapp

import cn.binarywang.wx.miniapp.api.WxMaService
import cn.binarywang.wx.miniapp.api.impl.WxMaServiceHttpClientImpl
import cn.binarywang.wx.miniapp.bean.WxMaJscode2SessionResult
import cn.binarywang.wx.miniapp.config.impl.WxMaDefaultConfigImpl
import me.chanjar.weixin.common.bean.WxOAuth2UserInfo
import me.chanjar.weixin.common.bean.oauth2.WxOAuth2AccessToken
import me.chanjar.weixin.mp.api.WxMpService
import me.chanjar.weixin.mp.api.impl.WxMpServiceHttpClientImpl
import me.chanjar.weixin.mp.config.impl.WxMpDefaultConfigImpl
import org.slf4j.LoggerFactory
import org.springframework.stereotype.Component
import net.uiam.connector.core.api.*
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError

/**
 * 微信小程序太阳码扫码登录 Provider
 *
 * PC 端展示小程序太阳码，用户用微信扫码后在小程序内确认登录。
 * 登录模式：EMBEDDED（前端展示太阳码图片）。
 *
 * 实现方式：
 * 1. 后端调用微信接口生成带参数的小程序码（太阳码）
 * 2. 前端展示太阳码图片
 * 3. 用户扫码 → 小程序内确认 → 前端轮询获取登录结果
 */
@Component
class WeappProvider : ConnectorProvider {
    private val logger = LoggerFactory.getLogger(WeappProvider::class.java)

    override val type: ConnectorType = ConnectorType.WEAPP
    override val configClass: Class<out ConnectorConfig> = WeappConfig::class.java

    // TODO: 太阳码模式待实现（后端生成小程序码 + 前端轮询），暂用 REDIRECT
    override fun getLoginMode(): LoginMode = LoginMode.REDIRECT

    override fun getAuthorizationUrl(config: ConnectorConfig, redirectUri: String, state: String): String {
        // 小程序登录暂用公众号 OAuth 跳转方式
        val weappConfig = config as WeappConfig
        val encodedRedirect = java.net.URLEncoder.encode(redirectUri, java.nio.charset.StandardCharsets.UTF_8)
        return "https://open.weixin.qq.com/connect/oauth2/authorize" +
            "?appid=${weappConfig.appId}" +
            "&redirect_uri=$encodedRedirect" +
            "&response_type=code" +
            "&scope=snsapi_userinfo" +
            "&state=$state" +
            "#wechat_redirect"
    }

    override fun exchangeToken(config: ConnectorConfig, code: String, redirectUri: String): TokenResult {
        val service = buildWxMpService(config as WeappConfig)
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
        val service = buildWxMpService(config as WeappConfig)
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
            ),
        )
    }

    override fun code2session(config: ConnectorConfig, jsCode: String): SocialUserInfo {
        val session = fetchSession(config as WeappConfig, jsCode)
        val openid = session.openid
            ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "微信 code2session 未返回 openid（jsCode 无效或已使用）")
        return SocialUserInfo(
            providerUserId = openid,
            unionId = session.unionid,
            rawUserInfo = mapOf("openid" to openid, "unionid" to session.unionid),
        )
    }

    /**
     * js_code → openid/unionid/session_key。session_key 只存在于本返回值，
     * 不落库不外发（P1 无手机号解密诉求；后续需要时另立存储与销毁策略）。
     */
    protected open fun fetchSession(config: WeappConfig, jsCode: String): WxMaJscode2SessionResult {
        val service = buildWxMaService(config)
        return service.jsCode2SessionInfo(jsCode)
    }

    private fun buildWxMaService(config: WeappConfig): WxMaService {
        val wxConfig = WxMaDefaultConfigImpl()
        wxConfig.appid = config.appId
        wxConfig.secret = config.appSecret
        val service = WxMaServiceHttpClientImpl()
        service.wxMaConfig = wxConfig
        return service
    }

    private fun buildWxMpService(config: WeappConfig): WxMpService {
        val wxConfig = WxMpDefaultConfigImpl()
        wxConfig.appId = config.appId
        wxConfig.secret = config.appSecret
        val service = WxMpServiceHttpClientImpl()
        service.wxMpConfigStorage = wxConfig
        return service
    }
}
