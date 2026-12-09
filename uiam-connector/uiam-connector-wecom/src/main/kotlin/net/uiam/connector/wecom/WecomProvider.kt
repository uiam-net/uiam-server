package net.uiam.connector.wecom

import me.chanjar.weixin.common.error.WxErrorException
import me.chanjar.weixin.cp.api.WxCpService
import me.chanjar.weixin.cp.api.impl.WxCpServiceImpl
import me.chanjar.weixin.cp.bean.WxCpOauth2UserInfo
import me.chanjar.weixin.cp.bean.WxCpUser
import me.chanjar.weixin.cp.config.impl.WxCpDefaultConfigImpl
import org.slf4j.LoggerFactory
import org.springframework.stereotype.Component
import net.uiam.connector.core.api.*
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import java.net.URLEncoder
import java.nio.charset.StandardCharsets

@Component
class WecomProvider : ConnectorProvider {
    private val logger = LoggerFactory.getLogger(WecomProvider::class.java)

    override val type: ConnectorType = ConnectorType.WECOM
    override val configClass: Class<out ConnectorConfig> = WecomConfig::class.java

    // 内嵌二维码登录
    override fun getLoginMode(): LoginMode = LoginMode.EMBEDDED
    override fun getEmbeddedSdkUrl(): String = "https://wwcdn.weixin.qq.com/node/wework/js/wwlogin.js"
    override fun getEmbeddedLoginParams(config: ConnectorConfig): Map<String, String> {
        val wecomConfig = config as WecomConfig
        return mapOf(
            "appid" to wecomConfig.corpId,
            "agentid" to wecomConfig.agentId.toString(),
        )
    }

    override fun getAuthorizationUrl(config: ConnectorConfig, redirectUri: String, state: String): String {
        val wecomConfig = config as WecomConfig
        val encodedRedirect = URLEncoder.encode(redirectUri, StandardCharsets.UTF_8)
        return "https://open.work.weixin.qq.com/wwopen/sso/qrConnect" +
            "?appid=${wecomConfig.corpId}" +
            "&agentid=${wecomConfig.agentId}" +
            "&redirect_uri=$encodedRedirect" +
            "&state=$state"
    }

    override fun exchangeToken(config: ConnectorConfig, code: String, redirectUri: String): TokenResult {
        val wecomConfig = config as WecomConfig
        val wxCpService = buildWxCpService(wecomConfig)
        // 两段上游调用分开接：授权码被拒是用户侧的认证失败（401），取 access token 失败
        // 是企业微信侧的凭据 / 网络问题（502），混在一个 try 里会把后者误报成「授权码被拒」
        val userId = try {
            wxCpService.getOauth2Service().getUserInfo(code).userId
        } catch (e: WxErrorException) {
            // 企业微信拒绝授权码（过期 / 已使用 / 应用无权限）：原始文案只进日志，不出网
            logger.warn("WeCom OAuth failed: code={} msg={}", e.error.errorCode, e.error.errorMsg)
            throwError(ErrorCodeEnum.CONNECTOR_AUTH_FAILED)
        } ?: run {
            logger.warn("WeCom OAuth 响应缺少 userId")
            throwError(ErrorCodeEnum.EXTERNAL_SERVICE_ERROR)
        }

        val accessToken = try {
            wxCpService.getAccessToken()
        } catch (e: WxErrorException) {
            logger.warn("WeCom getAccessToken failed: code={} msg={}", e.error.errorCode, e.error.errorMsg)
            throwError(ErrorCodeEnum.EXTERNAL_SERVICE_ERROR)
        }
        return TokenResult(accessToken = accessToken, openId = userId)
    }

    override fun getUserInfo(config: ConnectorConfig, token: TokenResult): SocialUserInfo {
        val wecomConfig = config as WecomConfig
        val wxCpService = buildWxCpService(wecomConfig)
        try {
            val wxCpUser: WxCpUser = wxCpService.getUserService().getById(token.openId!!)
            return SocialUserInfo(
                providerUserId = wxCpUser.userId,
                nickname = wxCpUser.name,
                avatar = wxCpUser.avatar,
                email = wxCpUser.email,
                phone = wxCpUser.mobile,
                rawUserInfo = mapOf(
                    "userid" to wxCpUser.userId,
                    "name" to wxCpUser.name,
                    "avatar" to wxCpUser.avatar,
                    "email" to wxCpUser.email,
                    "mobile" to wxCpUser.mobile,
                    "department" to wxCpUser.departIds,
                    "position" to wxCpUser.position,
                ),
            )
        } catch (e: WxErrorException) {
            // 授权码已通过、取通讯录成员失败属上游故障：原始文案只进日志，不出网
            logger.warn("WeCom getUserInfo failed: code={} msg={}", e.error.errorCode, e.error.errorMsg)
            throwError(ErrorCodeEnum.EXTERNAL_SERVICE_ERROR)
        }
    }

    /** 可覆写：单测注入 mock 客户端，不触达企业微信网络 */
    protected open fun buildWxCpService(config: WecomConfig): WxCpService {
        val wxConfig = WxCpDefaultConfigImpl()
        wxConfig.corpId = config.corpId
        wxConfig.corpSecret = config.secret
        wxConfig.agentId = config.agentId.toLong()
        val service = WxCpServiceImpl()
        service.wxCpConfigStorage = wxConfig
        return service
    }
}
