package net.uiam.connector.wecom

import me.chanjar.weixin.common.error.WxError
import me.chanjar.weixin.common.error.WxErrorException
import me.chanjar.weixin.cp.api.WxCpOAuth2Service
import me.chanjar.weixin.cp.api.WxCpService
import me.chanjar.weixin.cp.api.WxCpUserService
import me.chanjar.weixin.cp.bean.WxCpOauth2UserInfo
import me.chanjar.weixin.cp.bean.WxCpUser
import org.mockito.Mockito
import org.mockito.Mockito.`when`
import net.uiam.connector.core.api.TokenResult
import tech.zhenbei.unilibs.rest.problem.ProblemException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse

/**
 * WeCom Provider 的失败出口（R18 服务层收口）。
 *
 * 此前三处都抛裸 `RuntimeException`：企业微信侧拒绝授权码 / 取用户信息失败 / 返回里没有 userId，
 * 一路落成 500 `internal`，而 GitHub / Google 连接器已是明确的业务码。现在同口径：
 * 授权码被拒 401 `connector_auth_failed`，上游返回畸形或取用户信息失败 502 `external_service_error`；
 * 企业微信的原始错误文案只进日志，不出网。
 */
class WecomProviderTest {

    private val config = WecomConfig(corpId = "corp-1", agentId = 1000, secret = "secret")

    private val oauth2Service = Mockito.mock(WxCpOAuth2Service::class.java)
    private val userService = Mockito.mock(WxCpUserService::class.java)
    private val wxCpService = Mockito.mock(WxCpService::class.java).also { service ->
        `when`(service.oauth2Service).thenReturn(oauth2Service)
        `when`(service.userService).thenReturn(userService)
        `when`(service.accessToken).thenReturn("access-token")
    }

    /** 覆写 SDK 客户端构建，注入 mock——不触达企业微信网络 */
    private val provider = object : WecomProvider() {
        override fun buildWxCpService(config: WecomConfig): WxCpService = wxCpService
    }

    @Test
    fun `exchange token maps the oauth user id to the open id`() {
        `when`(oauth2Service.getUserInfo("code-1")).thenReturn(WxCpOauth2UserInfo().setUserId("zhangsan"))

        val token = provider.exchangeToken(config, "code-1", "https://app.example.com/callback")

        assertEquals("zhangsan", token.openId)
        assertEquals("access-token", token.accessToken)
    }

    @Test
    fun `rejected authorization code leaves as connector_auth_failed without provider text`() {
        `when`(oauth2Service.getUserInfo("bad-code")).thenThrow(WxErrorException(WxError(40029, "invalid code")))

        val problem = assertFailsWith<ProblemException> { provider.exchangeToken(config, "bad-code", "https://app.example.com/callback") }

        assertEquals("connector_auth_failed", problem.code)
        assertFalse(problem.detail.orEmpty().contains("invalid code"), "企业微信原始文案不得出网: ${problem.detail}")
    }

    @Test
    fun `access token fetch failure leaves as external_service_error not as a rejected authorization code`() {
        `when`(oauth2Service.getUserInfo("code-1")).thenReturn(WxCpOauth2UserInfo().setUserId("zhangsan"))
        `when`(wxCpService.accessToken).thenThrow(WxErrorException(WxError(40001, "invalid credential")))

        val problem = assertFailsWith<ProblemException> { provider.exchangeToken(config, "code-1", "https://app.example.com/callback") }

        assertEquals("external_service_error", problem.code)
        assertFalse(problem.detail.orEmpty().contains("invalid credential"), "企业微信原始文案不得出网: ${problem.detail}")
    }

    @Test
    fun `oauth response without user id leaves as external_service_error`() {
        `when`(oauth2Service.getUserInfo("code-1")).thenReturn(WxCpOauth2UserInfo())

        val problem = assertFailsWith<ProblemException> { provider.exchangeToken(config, "code-1", "https://app.example.com/callback") }

        assertEquals("external_service_error", problem.code)
    }

    @Test
    fun `user info maps profile fields`() {
        `when`(userService.getById("zhangsan")).thenReturn(
            WxCpUser().setUserId("zhangsan").setName("张三").setMobile("13800000000")
        )

        val info = provider.getUserInfo(config, TokenResult(accessToken = "access-token", openId = "zhangsan"))

        assertEquals("zhangsan", info.providerUserId)
        assertEquals("张三", info.nickname)
        assertEquals("13800000000", info.phone)
    }

    @Test
    fun `user info failure leaves as external_service_error without provider text`() {
        `when`(userService.getById("gone")).thenThrow(WxErrorException(WxError(60111, "userid not found")))

        val problem = assertFailsWith<ProblemException> {
            provider.getUserInfo(config, TokenResult(accessToken = "access-token", openId = "gone"))
        }

        assertEquals("external_service_error", problem.code)
        assertFalse(problem.detail.orEmpty().contains("userid not found"), "企业微信原始文案不得出网: ${problem.detail}")
    }
}
