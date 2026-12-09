package net.uiam.connector.weoa

import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * WeoaProvider 授权 URL（task-8 / spec §8 P2）：
 * 默认 snsapi_userinfo（登录语义不变）；scope 变体支持 snsapi_base 静默授权
 * （"识别即登录"，无 consent 页，仅取 openid）。
 */
class WeoaProviderTest {

    private val config = WeoaConfig(appId = "wx-app", appSecret = "s")

    @Test
    fun `默认授权 URL 为 snsapi_userinfo 且携带 state`() {
        val url = WeoaProvider().getAuthorizationUrl(config, "https://host/callback", "state-1")

        assertTrue(url.contains("snsapi_userinfo"), "默认 scope 不变: $url")
        assertTrue(url.contains("state-1"))
        assertTrue(url.startsWith("https://open.weixin.qq.com"))
    }

    @Test
    fun `snsapi_base 静默授权 URL 变体`() {
        val url = WeoaProvider().buildAuthorizationUrl(
            config, "https://host/callback", "state-2", WeoaProvider.SCOPE_BASE,
        )

        assertTrue(url.contains("snsapi_base"), "静默授权 scope: $url")
        assertFalse(url.contains("snsapi_userinfo"))
        assertTrue(url.contains("state-2"))
    }
}
