package net.uiam.server.e2e.support

import org.springframework.boot.test.context.TestConfiguration
import org.springframework.context.annotation.Bean
import net.uiam.connector.core.api.ConnectorConfig
import net.uiam.connector.core.api.ConnectorProvider
import net.uiam.connector.core.api.ConnectorType
import net.uiam.connector.core.api.SocialUserInfo
import net.uiam.connector.core.api.TokenResult
import net.uiam.connector.google.GoogleConfig

/**
 * 社交连接器 stub 配置（spec D3）。
 *
 * 按 bean 名 `"googleProvider"` 覆写 `@Component GoogleProvider`（`@Primary` 对 `List<ConnectorProvider>` 注入无效）。
 */
@TestConfiguration
class StubConnectorProviderConfig {

    @Bean("googleProvider")
    fun stubGoogleProvider(): ConnectorProvider = StubGoogleProvider()
}

/**
 * E2E 专用 Google 社交登录 stub IdP。
 *
 * 测试通过传入不同的 `code` 决定 `externalId`（`providerUserId`），无需访问 Google 真实网络。
 */
class StubGoogleProvider : ConnectorProvider {
    override val type: ConnectorType = ConnectorType.GOOGLE
    override val configClass: Class<out ConnectorConfig> = GoogleConfig::class.java

    override fun getAuthorizationUrl(config: ConnectorConfig, redirectUri: String, state: String): String =
        "https://stub.idp.e2e/authorize?state=$state"

    override fun exchangeToken(config: ConnectorConfig, code: String, redirectUri: String): TokenResult =
        TokenResult(accessToken = "stub-$code")

    override fun getUserInfo(config: ConnectorConfig, token: TokenResult): SocialUserInfo {
        val externalId = token.accessToken.removePrefix("stub-")
        return SocialUserInfo(
            providerUserId = externalId,
            nickname = "Stub $externalId",
            email = "$externalId@stub.e2e",
        )
    }
}
