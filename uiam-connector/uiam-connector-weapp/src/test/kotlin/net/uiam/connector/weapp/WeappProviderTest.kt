package net.uiam.connector.weapp

import cn.binarywang.wx.miniapp.bean.WxMaJscode2SessionResult
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import tech.zhenbei.unilibs.rest.problem.ProblemException

class WeappProviderTest {

    private class FakeProvider : WeappProvider() {
        lateinit var session: WxMaJscode2SessionResult
        var receivedJsCode: String? = null
        override fun fetchSession(config: WeappConfig, jsCode: String): WxMaJscode2SessionResult {
            receivedJsCode = jsCode
            return session
        }
    }

    @Test
    fun `code2session 映射 openid 与 unionid`() {
        val provider = FakeProvider()
        provider.session = WxMaJscode2SessionResult().apply {
            openid = "oX-1"
            unionid = "uX-1"
        }

        val user = provider.code2session(WeappConfig(appId = "wx-app", appSecret = "s"), "js-code-1")!!

        assertEquals("oX-1", user.providerUserId)
        assertEquals("uX-1", user.unionId)
        assertEquals("js-code-1", provider.receivedJsCode)
    }

    @Test
    fun `openid 缺失时报业务错误`() {
        val provider = FakeProvider()
        provider.session = WxMaJscode2SessionResult()

        assertThrows(ProblemException::class.java) {
            provider.code2session(WeappConfig(appId = "wx-app", appSecret = "s"), "js-code-1")
        }
    }
}
