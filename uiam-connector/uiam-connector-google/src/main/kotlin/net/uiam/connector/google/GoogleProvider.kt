package net.uiam.connector.google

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
 * Google OAuth 2.0 登录 Provider。
 *
 * 走标准 OAuth2 授权码流程（REDIRECT 模式），使用 Google 标准 OIDC 端点：
 *  1. [getAuthorizationUrl] → 跳转 Google 授权页
 *  2. [exchangeToken] → 用授权码换 access_token / id_token
 *  3. [getUserInfo] → 拉 `/userinfo` 组装 [SocialUserInfo]
 *
 * HTTP 调用通过 [restClient] 进行，默认使用 Spring [RestClient]。
 * 测试时可通过子类覆写注入 mock。
 *
 * @author UIAM Team
 */
@Component
class GoogleProvider : ConnectorProvider {
    private val logger = LoggerFactory.getLogger(GoogleProvider::class.java)

    override val type: ConnectorType = ConnectorType.GOOGLE
    override val configClass: Class<out ConnectorConfig> = GoogleConfig::class.java

    companion object {
        private const val AUTHORIZE_URL = "https://accounts.google.com/o/oauth2/v2/auth"
        private const val TOKEN_URL = "https://oauth2.googleapis.com/token"
        private const val USERINFO_URL = "https://www.googleapis.com/oauth2/v3/userinfo"
        // openid 走 OIDC，email/profile 拿用户资料
        private const val DEFAULT_SCOPE = "openid email profile"
    }

    override fun getLoginMode(): LoginMode = LoginMode.REDIRECT

    override fun getAuthorizationUrl(config: ConnectorConfig, redirectUri: String, state: String): String {
        val gConfig = config as GoogleConfig
        val params = LinkedMultiValueMap<String, String>().apply {
            add("client_id", gConfig.clientId)
            add("redirect_uri", redirectUri)
            add("response_type", "code")
            add("scope", DEFAULT_SCOPE)
            add("state", state)
            // prompt=select_account 让用户选择账号，提升多账号场景体验
            add("prompt", "select_account")
        }
        return AUTHORIZE_URL + "?" + toQueryString(params)
    }

    override fun exchangeToken(config: ConnectorConfig, code: String, redirectUri: String): TokenResult {
        val gConfig = config as GoogleConfig
        val resp = postFormForJson(
            TOKEN_URL,
            mapOf(
                "client_id" to gConfig.clientId,
                "client_secret" to gConfig.clientSecret,
                "code" to code,
                "grant_type" to "authorization_code",
                "redirect_uri" to redirectUri,
            )
        )

        val error = resp.get("error")?.asText()
        if (error != null) {
            val desc = resp.get("error_description")?.asText() ?: error
            logger.warn("Google token exchange failed: {}", desc)
            // 授权码被第三方拒绝是 401 社交认证失败；provider 文案只进日志，不进 detail
            throwError(ErrorCodeEnum.CONNECTOR_AUTH_FAILED)
        }

        return TokenResult(
            accessToken = resp.get("access_token").asText(),
            refreshToken = resp.get("refresh_token")?.asText(),
            expiresIn = resp.get("expires_in")?.asLong(),
            // Google 的 subject (sub) 在 id_token 里，userinfo 阶段会重新拉取；此处不预解析 id_token
            openId = null,
            unionId = null,
        )
    }

    override fun getUserInfo(config: ConnectorConfig, token: TokenResult): SocialUserInfo {
        val node = getJsonWithBearer(USERINFO_URL, token.accessToken)

        val sub = node.get("sub")?.asText()
            ?: run {
                logger.warn("Google userinfo response missing 'sub' field")
                throwError(ErrorCodeEnum.EXTERNAL_SERVICE_ERROR)
            }

        return SocialUserInfo(
            // Google 以 sub 作为稳定唯一标识
            providerUserId = sub,
            unionId = null,
            nickname = node.get("name")?.asText() ?: node.get("given_name")?.asText(),
            avatar = node.get("picture")?.asText(),
            email = node.get("email")?.asText(),
            rawUserInfo = mapOf(
                "sub" to sub,
                "name" to node.get("name")?.asText(),
                "given_name" to node.get("given_name")?.asText(),
                "family_name" to node.get("family_name")?.asText(),
                "picture" to node.get("picture")?.asText(),
                "email" to node.get("email")?.asText(),
                "email_verified" to node.get("email_verified")?.asText(),
                "locale" to node.get("locale")?.asText(),
            ),
        )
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
