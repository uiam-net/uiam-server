package net.uiam.protocol.header

import net.uiam.protocol.header.service.HeaderLaunchConfig
import net.uiam.protocol.header.service.Oauth2ProxyConfigGenerator
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * oauth2-proxy 配置生成器契约测试（app-protocol-adapter task-7）。
 *
 * 输出必须可直接粘贴进 oauth2-proxy 配置：provider=oidc、issuer/client-id/client-secret/
 * scope/cookie 均为 oauth2-proxy 标准配置键。
 */
class Oauth2ProxyConfigGeneratorTest {

    private val generator = Oauth2ProxyConfigGenerator()

    private val app = HeaderLaunchConfig(
        issuer = "https://iam.example.com",
        clientId = "app-client-id",
        clientSecret = "app-client-secret",
        cookieSecret = "cookie-secret-base64=="
    )

    @Test
    fun `generated yaml uses oidc provider with standard scope`() {
        val yaml = generator.generate(app)

        assertTrue(yaml.contains("provider: \"oidc\""), "must declare provider oidc")
        assertTrue(yaml.contains("scope: \"openid profile email\""), "default scope must be openid profile email")
    }

    @Test
    fun `generated yaml carries issuer client credentials and cookie secret`() {
        val yaml = generator.generate(app)

        assertTrue(yaml.contains("oidc_issuer_url: \"https://iam.example.com\""), "issuer= line")
        assertTrue(yaml.contains("client_id: \"app-client-id\""), "client_id= line")
        assertTrue(yaml.contains("client_secret: \"app-client-secret\""), "client_secret= line")
        assertTrue(yaml.contains("cookie_secret: \"cookie-secret-base64==\""), "cookie_secret= line")
    }

    @Test
    fun `email_domains omitted when not configured`() {
        val yaml = generator.generate(app)

        assertFalse(yaml.contains("email_domains"), "email_domains line must be absent when not configured")
    }

    @Test
    fun `email_domains rendered when configured`() {
        val yaml = generator.generate(
            app.copy(emailDomains = listOf("example.com", "corp.example.com"))
        )

        assertTrue(yaml.contains("email_domains:"), "email_domains key present when configured")
        assertTrue(yaml.contains("- example.com"))
        assertTrue(yaml.contains("- corp.example.com"))
    }

    @Test
    fun `redirect_url rendered when configured`() {
        val yaml = generator.generate(app.copy(redirectUrl = "https://app.example.com/oauth2/callback"))

        assertTrue(yaml.contains("redirect_url: \"https://app.example.com/oauth2/callback\""))
    }

    @Test
    fun `yaml scalars escape backslash and double quotes`() {
        val yaml = generator.generate(app.copy(clientSecret = "se\"cret\\x"))

        assertTrue(yaml.contains("client_secret: \"se\\\"cret\\\\x\""), "双引号标量必须转义 \" 与 \\")
    }
}
