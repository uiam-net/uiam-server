package net.uiam.connector.github

import org.mockito.Mockito
import org.springframework.http.MediaType
import org.springframework.util.LinkedMultiValueMap
import org.springframework.web.client.RestClient
import tech.zhenbei.unilibs.rest.problem.ProblemException
import tools.jackson.databind.json.JsonMapper
import tools.jackson.databind.JsonNode
import tools.jackson.databind.ObjectMapper
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import net.uiam.connector.core.api.LoginMode
import net.uiam.connector.core.api.TokenResult

/**
 * GitHub Provider 单元测试。
 *
 * 通过子类覆写 [GithubProvider] 的 open 方法注入 fake JSON 响应，
 * 验证 OAuth 三步逻辑（授权 URL、token 解析、userinfo 映射）而不依赖真实 HTTP。
 */
class GithubProviderTest {

    private val mapper = JsonMapper.builder().findAndAddModules().build()

    /** 构造一个可注入 fake 响应的 Provider */
    private fun provider(
        tokenJson: JsonNode? = null,
        userJson: JsonNode? = null,
        email: String? = null
    ) = object : GithubProvider() {
        override fun postFormForJson(url: String, form: Map<String, String>): JsonNode =
            tokenJson ?: throw IllegalStateException("no fake token json")
        override fun getJsonWithBearer(url: String, accessToken: String): JsonNode =
            userJson ?: throw IllegalStateException("no fake user json")
        override fun fetchPrimaryEmail(accessToken: String): String? = email
    }

    @Test
    fun `getLoginMode is REDIRECT`() {
        assertEquals(LoginMode.REDIRECT, GithubProvider().getLoginMode())
    }

    @Test
    fun `authorization url contains client_id redirect_uri scope and state`() {
        val url = GithubProvider().getAuthorizationUrl(
            GithubConfig(clientId = "Iv1.abc", clientSecret = "secret"),
            redirectUri = "https://app.example.com/callback",
            state = "xyz123"
        )
        assertTrue(url.startsWith("https://github.com/login/oauth/authorize?"), url)
        assertTrue(url.contains("client_id=Iv1.abc"), url)
        assertTrue(url.contains("redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback"), url)
        assertTrue(url.contains("scope=read%3Auser+user%3Aemail"), url)
        assertTrue(url.contains("state=xyz123"), url)
    }

    @Test
    fun `exchangeToken parses access_token and expires_in`() {
        val json = mapper.readTree(
            """{"access_token":"gho_abc","token_type":"bearer","scope":"read:user","expires_in":28800}"""
        )
        val token = provider(tokenJson = json).exchangeToken(
            GithubConfig(clientId = "c", clientSecret = "s"),
            code = "code123",
            redirectUri = "https://app.example.com/callback"
        )
        assertEquals("gho_abc", token.accessToken)
        assertEquals(28800L, token.expiresIn)
        assertNull(token.refreshToken) // GitHub 授权码流程默认不发 refresh_token
        assertNull(token.openId)
    }

    @Test
    fun `exchangeToken throws connector_auth_failed on provider error`() {
        val json = mapper.readTree(
            """{"error":"bad_verification_code","error_description":"code expired"}"""
        )
        val ex = assertFailsWith<ProblemException> {
            provider(tokenJson = json).exchangeToken(
                GithubConfig(clientId = "c", clientSecret = "s"),
                code = "bad",
                redirectUri = "https://app.example.com/callback"
            )
        }
        // 统一错误出口：授权码被第三方拒绝是 401 社交认证失败；provider 的
        // error_description 只进日志，不得随 detail 外泄
        assertEquals("connector_auth_failed", ex.code)
        assertTrue(!ex.detail.orEmpty().contains("code expired"), "provider response text must not leak into detail: ${ex.detail}")
    }

    @Test
    fun `exchangeToken throws external_service_error on empty provider body`() {
        val ex = assertFailsWith<ProblemException> {
            providerWithNullTokenBody().exchangeToken(
                GithubConfig(clientId = "c", clientSecret = "s"),
                code = "code123",
                redirectUri = "https://app.example.com/callback"
            )
        }
        assertEquals("external_service_error", ex.code)
    }

    @Test
    fun `getUserInfo maps id login avatar and falls back to primary email`() {
        val userJson = mapper.readTree(
            """
            {"id":12345,"login":"octocat","name":"The Octocat",
             "avatar_url":"https://avatars.githubusercontent.com/u/583231?v=4",
             "email":null,"html_url":"https://github.com/octocat",
             "company":"GitHub","location":"San Francisco"}
            """.trimIndent()
        )
        val info = provider(userJson = userJson, email = "octocat@example.com").getUserInfo(
            GithubConfig(),
            TokenResult(accessToken = "gho_abc")
        )
        assertEquals("12345", info.providerUserId, "providerUserId must be numeric id as string")
        assertEquals("octocat", info.nickname)
        assertEquals("The Octocat", info.rawUserInfo["name"])
        assertEquals("https://avatars.githubusercontent.com/u/583231?v=4", info.avatar)
        assertEquals("octocat@example.com", info.email, "should fall back to primary email when public email null")
        assertNull(info.unionId, "GitHub has no unionId")
    }

    @Test
    fun `getUserInfo uses public email when present`() {
        val userJson = mapper.readTree(
            """{"id":1,"login":"u","name":"n","avatar_url":"a","email":"public@example.com"}"""
        )
        val info = provider(userJson = userJson, email = "should-not-be-used@example.com").getUserInfo(
            GithubConfig(),
            TokenResult(accessToken = "t")
        )
        assertEquals("public@example.com", info.email)
    }

    @Test
    fun `getUserInfo throws external_service_error when id missing`() {
        val userJson = mapper.readTree("""{"login":"no-id"}""")
        val ex = assertFailsWith<ProblemException> {
            provider(userJson = userJson).getUserInfo(GithubConfig(), TokenResult(accessToken = "t"))
        }
        assertEquals("external_service_error", ex.code)
    }

    @Test
    fun `getUserInfo throws external_service_error on empty provider body`() {
        val ex = assertFailsWith<ProblemException> {
            providerWithNullUserBody().getUserInfo(GithubConfig(), TokenResult(accessToken = "t"))
        }
        assertEquals("external_service_error", ex.code)
    }

    /**
     * 构造 RestClient 链路 mock：最终 `.body(JsonNode::class.java)` 返回 null，
     * 命中 provider 的「上游返回空 body」分支。
     */
    private fun providerWithNullTokenBody(): GithubProvider = providerWithNullBody(
        url = "https://github.com/login/oauth/access_token",
        isPost = true
    )

    private fun providerWithNullUserBody(): GithubProvider = providerWithNullBody(
        url = "https://api.github.com/user",
        isPost = false
    )

    private fun providerWithNullBody(url: String, isPost: Boolean): GithubProvider {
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
            Mockito.doReturn(getSpec).`when`(getSpec).header("Accept", MediaType.APPLICATION_JSON_VALUE)
            Mockito.doReturn(responseSpec).`when`(getSpec).retrieve()
        }

        return object : GithubProvider() {
            override val restClient: RestClient = rc
        }
    }

    @Test
    fun `rawUserInfo preserves key GitHub fields`() {
        val userJson = mapper.readTree(
            """{"id":42,"login":"ln","name":"Ln","avatar_url":"av","email":"e@e.com","html_url":"hu","company":"co","location":"lo"}"""
        )
        val raw = provider(userJson = userJson, email = "e@e.com")
            .getUserInfo(GithubConfig(), TokenResult(accessToken = "t")).rawUserInfo
        assertNotNull(raw["id"])
        assertEquals("hu", raw["html_url"])
        assertEquals("co", raw["company"])
    }
}
