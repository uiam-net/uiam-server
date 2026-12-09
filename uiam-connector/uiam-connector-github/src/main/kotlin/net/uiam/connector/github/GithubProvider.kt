package net.uiam.connector.github

import tools.jackson.databind.JsonNode
import org.slf4j.LoggerFactory
import org.springframework.http.MediaType
import org.springframework.stereotype.Component
import org.springframework.util.LinkedMultiValueMap
import org.springframework.web.client.RestClient
import net.uiam.connector.core.api.ConnectorConfig
import net.uiam.connector.core.api.ConnectorProvider
import net.uiam.connector.core.api.ConnectorType
import net.uiam.connector.core.api.LoginMode
import net.uiam.connector.core.api.SocialUserInfo
import net.uiam.connector.core.api.TokenResult
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import java.net.URLEncoder
import java.nio.charset.StandardCharsets

/**
 * GitHub OAuth App 登录 Provider。
 *
 * 走标准 OAuth2 授权码流程（REDIRECT 模式）：
 *  1. [getAuthorizationUrl] → 跳转到 GitHub 授权页
 *  2. [exchangeToken] → 用授权码换 access_token
 *  3. [getUserInfo] → 拉 `/user` + `/user/emails`，组装 [SocialUserInfo]
 *
 * HTTP 调用通过 [restClient] 进行，默认使用 Spring [RestClient]。
 * 测试时可通过子类覆写 [newRestClient] 注入 mock。
 *
 * @author UIAM Team
 */
@Component
class GithubProvider : ConnectorProvider {
    private val logger = LoggerFactory.getLogger(GithubProvider::class.java)

    override val type: ConnectorType = ConnectorType.GITHUB
    override val configClass: Class<out ConnectorConfig> = GithubConfig::class.java

    companion object {
        private const val AUTHORIZE_URL = "https://github.com/login/oauth/authorize"
        private const val TOKEN_URL = "https://github.com/login/oauth/access_token"
        private const val USER_URL = "https://api.github.com/user"
        private const val EMAILS_URL = "https://api.github.com/user/emails"
        // read:user 获取用户资料，user:email 获取私有邮箱
        private const val DEFAULT_SCOPE = "read:user user:email"
    }

    override fun getLoginMode(): LoginMode = LoginMode.REDIRECT

    override fun getAuthorizationUrl(config: ConnectorConfig, redirectUri: String, state: String): String {
        val ghConfig = config as GithubConfig
        val params = LinkedMultiValueMap<String, String>().apply {
            add("client_id", ghConfig.clientId)
            add("redirect_uri", redirectUri)
            add("scope", DEFAULT_SCOPE)
            add("state", state)
        }
        return AUTHORIZE_URL + "?" + toQueryString(params)
    }

    override fun exchangeToken(config: ConnectorConfig, code: String, redirectUri: String): TokenResult {
        val ghConfig = config as GithubConfig
        val resp = postFormForJson(
            TOKEN_URL,
            mapOf(
                "client_id" to ghConfig.clientId,
                "client_secret" to ghConfig.clientSecret,
                "code" to code,
                "redirect_uri" to redirectUri,
            )
        )

        val error = resp.get("error")?.asText()
        if (error != null) {
            val desc = resp.get("error_description")?.asText() ?: error
            logger.warn("GitHub token exchange failed: {}", desc)
            // 授权码被第三方拒绝是 401 社交认证失败；provider 文案只进日志，不进 detail
            throwError(ErrorCodeEnum.CONNECTOR_AUTH_FAILED)
        }

        return TokenResult(
            accessToken = resp.get("access_token").asText(),
            refreshToken = resp.get("refresh_token")?.asText(),
            expiresIn = resp.get("expires_in")?.asLong(),
            // GitHub 无 openid/unionid 概念，以用户数字 id 作为 providerUserId（在 getUserInfo 中填充）
            openId = null,
            unionId = null,
        )
    }

    override fun getUserInfo(config: ConnectorConfig, token: TokenResult): SocialUserInfo {
        val userNode = getJsonWithBearer(USER_URL, token.accessToken)

        val providerUserId = userNode.get("id")?.asText()
            ?: run {
                logger.warn("GitHub /user response missing 'id' field")
                throwError(ErrorCodeEnum.EXTERNAL_SERVICE_ERROR)
            }
        val nickname = userNode.get("login")?.asText()
        val avatar = userNode.get("avatar_url")?.asText()
        val name = userNode.get("name")?.asText()
        // 注意：node.get("email") 在 JSON 为 null 时返回 NullNode，asText() 返回 "null" 而非 null。
        // 用 hasNonNull 判断，避免把字面 "null" 当成真实邮箱。
        val publicEmail = userNode.takeIf { it.hasNonNull("email") }?.get("email")?.asText()

        // 公开 email 可能为 null，需调 /user/emails 取主邮箱
        val email = publicEmail ?: fetchPrimaryEmail(token.accessToken)

        return SocialUserInfo(
            providerUserId = providerUserId,
            unionId = null,
            nickname = nickname,
            avatar = avatar,
            email = email,
            rawUserInfo = mapOf(
                "id" to providerUserId,
                "login" to nickname,
                "name" to name,
                "avatar_url" to avatar,
                "email" to email,
                "html_url" to userNode.get("html_url")?.asText(),
                "company" to userNode.get("company")?.asText(),
                "location" to userNode.get("location")?.asText(),
            ),
        )
    }

    /**
     * 拉取 GitHub 主邮箱（公开 email 为空时使用）。
     * 取 primary=true 且 verified=true 的第一条。
     *
     * 设为 open 以便测试覆写。
     */
    protected open fun fetchPrimaryEmail(accessToken: String): String? {
        return try {
            val emails = restClient.get()
                .uri(EMAILS_URL)
                .header("Authorization", "Bearer $accessToken")
                .header("Accept", MediaType.APPLICATION_JSON_VALUE)
                .retrieve()
                .body(Array<JsonNode>::class.java)
                ?: return null

            emails.firstOrNull { it.get("primary")?.asBoolean() == true && it.get("verified")?.asBoolean() == true }
                ?.get("email")?.asText()
        } catch (ex: Exception) {
            logger.debug("Failed to fetch GitHub primary email", ex)
            null
        }
    }

    /**
     * POST 表单并返回 JSON。设为 open 以便测试覆写注入 fake 响应。
     */
    protected open fun postFormForJson(url: String, form: Map<String, String>): JsonNode {
        val multi = LinkedMultiValueMap<String, String>()
        form.forEach { (k, v) -> multi.add(k, v) }
        return restClient.post()
            .uri(url)
            .accept(MediaType.APPLICATION_JSON)
            .contentType(MediaType.APPLICATION_FORM_URLENCODED)
            .body(multi)
            .retrieve()
            .body(JsonNode::class.java)
            ?: run {
                logger.warn("Upstream provider returned empty body: url={}", url)
                throwError(ErrorCodeEnum.EXTERNAL_SERVICE_ERROR)
            }
    }

    /**
     * 带 Bearer token GET JSON。设为 open 以便测试覆写注入 fake 响应。
     */
    protected open fun getJsonWithBearer(url: String, accessToken: String): JsonNode {
        return restClient.get()
            .uri(url)
            .header("Authorization", "Bearer $accessToken")
            .header("Accept", MediaType.APPLICATION_JSON_VALUE)
            .retrieve()
            .body(JsonNode::class.java)
            ?: run {
                logger.warn("Upstream provider returned empty body: url={}", url)
                throwError(ErrorCodeEnum.EXTERNAL_SERVICE_ERROR)
            }
    }

    /**
     * 默认 RestClient。设为 open 以便测试子类覆写注入 mock。
     */
    protected open val restClient: RestClient = RestClient.create()

    private fun toQueryString(params: LinkedMultiValueMap<String, String>): String {
        return params.entries.joinToString("&") { (k, values) ->
            values.joinToString("&") { v ->
                URLEncoder.encode(k, StandardCharsets.UTF_8) + "=" + URLEncoder.encode(v, StandardCharsets.UTF_8)
            }
        }
    }
}
