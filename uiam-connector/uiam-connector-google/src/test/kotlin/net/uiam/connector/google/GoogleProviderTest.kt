package net.uiam.connector.google

import org.mockito.Mockito
import org.springframework.http.MediaType
import org.springframework.util.LinkedMultiValueMap
import org.springframework.web.client.RestClient
import tech.zhenbei.unilibs.rest.problem.ProblemException
import tools.jackson.databind.JsonNode
import tools.jackson.databind.ObjectMapper
import tools.jackson.databind.json.JsonMapper
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue
import net.uiam.connector.core.api.LoginMode
import net.uiam.connector.core.api.TokenResult

/**
 * Google Provider 单元测试。
 *
 * 通过子类覆写 [GoogleProvider] 的 open 方法注入 fake JSON 响应，
 * 验证 OAuth 三步逻辑（授权 URL、token 解析、userinfo 映射）而不依赖真实 HTTP。
 */
class GoogleProviderTest {

    private val mapper = JsonMapper.builder().findAndAddModules().build()

    /** 构造一个可注入 fake 响应的 Provider */
    private fun provider(
        tokenJson: JsonNode? = null,
        userJson: JsonNode? = null
    ) = object : GoogleProvider() {
        override fun postFormForJson(url: String, form: Map<String, String>): JsonNode =
            tokenJson ?: throw IllegalStateException("no fake token json")
        override fun getJsonWithBearer(url: String, accessToken: String): JsonNode =
            userJson ?: throw IllegalStateException("no fake user json")
    }

    @Test
    fun `getLoginMode is REDIRECT`() {
        assertEquals(LoginMode.REDIRECT, GoogleProvider().getLoginMode())
    }

    @Test
    fun `authorization url contains openid scope response_type and select_account prompt`() {
        val url = GoogleProvider().getAuthorizationUrl(
            GoogleConfig(clientId = "xxx.apps.googleusercontent.com", clientSecret = "secret"),
            redirectUri = "https://app.example.com/callback",
            state = "st456"
        )
        assertTrue(url.startsWith("https://accounts.google.com/o/oauth2/v2/auth?"), url)
        assertTrue(url.contains("client_id=xxx.apps.googleusercontent.com"), url)
        assertTrue(url.contains("response_type=code"), url)
        assertTrue(url.contains("scope=openid+email+profile"), url)
        assertTrue(url.contains("prompt=select_account"), url)
        assertTrue(url.contains("state=st456"), url)
    }

    @Test
    fun `exchangeToken parses access_token refresh_token and expires_in`() {
        val json = mapper.readTree(
            """{"access_token":"ya29.token","refresh_token":"1//refresh","expires_in":3599,"token_type":"Bearer"}"""
        )
        val token = provider(tokenJson = json).exchangeToken(
            GoogleConfig(clientId = "c", clientSecret = "s"),
            code = "code789",
            redirectUri = "https://app.example.com/callback"
        )
        assertEquals("ya29.token", token.accessToken)
        assertEquals("1//refresh", token.refreshToken, "Google may issue refresh_token on first consent")
        assertEquals(3599L, token.expiresIn)
    }

    @Test
    fun `exchangeToken throws connector_auth_failed on provider error`() {
        val json = mapper.readTree(
            """{"error":"invalid_grant","error_description":"Bad code"}"""
        )
        val ex = assertFailsWith<ProblemException> {
            provider(tokenJson = json).exchangeToken(
                GoogleConfig(clientId = "c", clientSecret = "s"),
                code = "bad",
                redirectUri = "https://app.example.com/callback"
            )
        }
        // 统一错误出口：授权码被第三方拒绝是 401 社交认证失败；provider 的
        // error_description 只进日志，不得随 detail 外泄
        assertEquals("connector_auth_failed", ex.code)
        assertTrue(!ex.detail.orEmpty().contains("Bad code"), "provider response text must not leak into detail: ${ex.detail}")
    }

    @Test
    fun `exchangeToken throws external_service_error on empty provider body`() {
        val ex = assertFailsWith<ProblemException> {
            providerWithNullBody(url = "https://oauth2.googleapis.com/token", isPost = true).exchangeToken(
                GoogleConfig(clientId = "c", clientSecret = "s"),
                code = "code789",
                redirectUri = "https://app.example.com/callback"
            )
        }
        assertEquals("external_service_error", ex.code)
    }

    @Test
    fun `getUserInfo maps sub as providerUserId with name picture and email`() {
        val userJson = mapper.readTree(
            """
            {"sub":"1234567890","name":"Alice Smith","given_name":"Alice","family_name":"Smith",
             "picture":"https://lh3.googleusercontent.com/a/photo","email":"alice@gmail.com",
             "email_verified":"true","locale":"en"}
            """.trimIndent()
        )
        val info = provider(userJson = userJson).getUserInfo(
            GoogleConfig(),
            TokenResult(accessToken = "ya29.token")
        )
        assertEquals("1234567890", info.providerUserId, "sub is the stable identifier")
        assertEquals("Alice Smith", info.nickname)
        assertEquals("https://lh3.googleusercontent.com/a/photo", info.avatar)
        assertEquals("alice@gmail.com", info.email)
        assertNull(info.unionId)
        assertEquals("true", info.rawUserInfo["email_verified"])
    }

    @Test
    fun `getUserInfo throws external_service_error when sub missing`() {
        val userJson = mapper.readTree("""{"name":"No Sub"}""")
        val ex = assertFailsWith<ProblemException> {
            provider(userJson = userJson).getUserInfo(GoogleConfig(), TokenResult(accessToken = "t"))
        }
        assertEquals("external_service_error", ex.code)
    }

    @Test
    fun `getUserInfo throws external_service_error on empty provider body`() {
        val ex = assertFailsWith<ProblemException> {
            providerWithNullBody(url = "https://www.googleapis.com/oauth2/v3/userinfo", isPost = false)
                .getUserInfo(GoogleConfig(), TokenResult(accessToken = "t"))
        }
        assertEquals("external_service_error", ex.code)
    }

    /**
     * 构造 RestClient 链路 mock：最终 `.body(JsonNode::class.java)` 返回 null，
     * 命中 provider 的「上游返回空 body」分支。
     */
    private fun providerWithNullBody(url: String, isPost: Boolean): GoogleProvider {
        val responseSpec = Mockito.mock(RestClient.ResponseSpec::class.java)
        Mockito.doReturn(null).`when`(responseSpec).body(JsonNode::class.java)

        val rc = Mockito.mock(RestClient::class.java)
        if (isPost) {
            val postSpec = Mockito.mock(RestClient.RequestBodyUriSpec::class.java)
            Mockito.doReturn(postSpec).`when`(rc).post()
            Mockito.doReturn(postSpec).`when`(postSpec).uri(url)
            Mockito.doReturn(postSpec).`when`(postSpec).accept(MediaType.APPLICATION_JSON)
            Mockito.doReturn(postSpec).`when`(postSpec).contentType(MediaType.APPLICATION_FORM_URLENCODED)
            Mockito.doReturn(postSpec).`when`(postSpec)
                .body(org.mockito.ArgumentMatchers.any<LinkedMultiValueMap<String, String>>())
            Mockito.doReturn(responseSpec).`when`(postSpec).retrieve()
        } else {
            val getSpec: RestClient.RequestHeadersUriSpec<*> =
                Mockito.mock(RestClient.RequestHeadersUriSpec::class.java)
            Mockito.doReturn(getSpec).`when`(rc).get()
            Mockito.doReturn(getSpec).`when`(getSpec).uri(url)
            Mockito.doReturn(getSpec).`when`(getSpec).header("Authorization", "Bearer t")
            Mockito.doReturn(responseSpec).`when`(getSpec).retrieve()
        }

        return object : GoogleProvider() {
            override val restClient: RestClient = rc
        }
    }

    @Test
    fun `getUserInfo falls back to given_name when name missing`() {
        val userJson = mapper.readTree(
            """{"sub":"1","given_name":"Bob","picture":"p","email":"b@b.com"}"""
        )
        val info = provider(userJson = userJson).getUserInfo(GoogleConfig(), TokenResult(accessToken = "t"))
        assertEquals("Bob", info.nickname)
    }
}
