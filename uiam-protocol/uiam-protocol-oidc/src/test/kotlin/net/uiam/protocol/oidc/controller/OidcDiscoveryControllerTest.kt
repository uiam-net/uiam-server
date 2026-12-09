package net.uiam.protocol.oidc.controller

import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * OIDC 发现端点契约测试。
 *
 * 验证返回的 discovery 文档包含标准客户端（Higress oidc 插件、各类 OIDC SDK）所需的关键字段，
 * 并对齐 RFC 8414 (OAuth 2.0 Authorization Server Metadata) 与 OIDC Discovery 1.0 规范。
 */
class OidcDiscoveryControllerTest {

    private val issuer = "https://iam.example.com"

    private fun newController(
        issuerUrl: String = issuer,
        authorizationEndpoint: String = "/oidc/authorize",
        tokenEndpoint: String = "/oidc/token",
        jwkSetEndpoint: String = "/oidc/jwks",
        introspectionEndpoint: String = "/oidc/introspect",
        revocationEndpoint: String = "/oidc/revoke",
        userInfoEndpoint: String = "/oidc/userinfo",
        logoutEndpoint: String = "/oidc/logout"
    ): OidcDiscoveryController {
        val settings = AuthorizationServerSettings.builder()
            .issuer(issuerUrl)
            .authorizationEndpoint(authorizationEndpoint)
            .tokenEndpoint(tokenEndpoint)
            .jwkSetEndpoint(jwkSetEndpoint)
            .tokenIntrospectionEndpoint(introspectionEndpoint)
            .tokenRevocationEndpoint(revocationEndpoint)
            .oidcUserInfoEndpoint(userInfoEndpoint)
            .oidcLogoutEndpoint(logoutEndpoint)
            .build()

        val controller = OidcDiscoveryController()
        // 反射注入两个 @Autowired lateinit 字段
        val settingsField = OidcDiscoveryController::class.java.getDeclaredField("authorizationServerSettings")
        settingsField.isAccessible = true
        settingsField.set(controller, settings)
        // applicationService 在 getOidcProviderConfiguration() 中未使用，传 null 即可
        val appField = OidcDiscoveryController::class.java.getDeclaredField("applicationService")
        appField.isAccessible = true
        appField.set(controller, null)
        return controller
    }

    @Test
    fun `discovery exposes all required endpoints with full issuer prefix`() {
        val config = newController().getOidcProviderConfiguration()

        assertEquals(issuer, config["issuer"])
        assertEquals("$issuer/oidc/authorize", config["authorization_endpoint"])
        assertEquals("$issuer/oidc/token", config["token_endpoint"])
        assertEquals("$issuer/oidc/jwks", config["jwks_uri"])
        assertEquals("$issuer/oidc/userinfo", config["userinfo_endpoint"])
        assertEquals("$issuer/oidc/logout", config["end_session_endpoint"])
    }

    @Test
    fun `discovery uses RFC 8414 standard metadata names for introspection and revocation`() {
        val config = newController().getOidcProviderConfiguration()

        // 必须用 RFC 8414 标准名，而非旧的 token_introspection_endpoint / token_revocation_endpoint
        assertEquals("$issuer/oidc/introspect", config["introspection_endpoint"])
        assertEquals("$issuer/oidc/revoke", config["revocation_endpoint"])
        assertFalse(config.containsKey("token_introspection_endpoint"), "should drop legacy non-standard name")
        assertFalse(config.containsKey("token_revocation_endpoint"), "should drop legacy non-standard name")
    }

    @Test
    fun `grant_types_supported includes device_code for input-constrained devices`() {
        val grantTypes = (config["grant_types_supported"] as List<*>)
        assertTrue(grantTypes.contains("authorization_code"))
        assertTrue(grantTypes.contains("client_credentials"))
        assertTrue(grantTypes.contains("refresh_token"))
        // RFC 8628 device authorization grant —— createDeviceClient() 已支持，必须声明以便客户端发现
        assertTrue(
            grantTypes.contains("urn:ietf:params:oauth:grant-type:device_code"),
            "device_code grant must be advertised for TV/printer clients"
        )
    }

    @Test
    fun `code_challenge_methods_supported declares PKCE S256 for public clients`() {
        val methods = (config["code_challenge_methods_supported"] as List<*>)
        assertTrue(methods.contains("S256"), "PKCE S256 must be declared for SPA/mobile public clients")
    }

    @Test
    fun `claims_supported exposes standard OIDC and uiam business claims`() {
        val claims = (config["claims_supported"] as List<*>)
        // 标准 OIDC claims
        assertTrue(claims.contains("sub"))
        assertTrue(claims.contains("email"))
        // uiam 业务 claims（见 JwtTokenCustomizerConfig，写入 access_token / id_token）
        assertTrue(claims.contains("tenant_id"))
        assertTrue(claims.contains("space_id"))
        assertTrue(claims.contains("user_id"))
    }

    @Test
    fun `request_parameter_supported is explicitly false`() {
        // uiam 未实现 RFC 9101 (JAR)，显式声明避免客户端误用
        assertEquals(false, config["request_parameter_supported"])
    }

    @Test
    fun `scopes_supported includes offline_access for refresh tokens`() {
        val scopes = (config["scopes_supported"] as List<*>)
        assertTrue(scopes.contains("offline_access"), "offline_access required for refresh_token grant")
    }

    @Test
    fun `registration_endpoint declared for RFC 7591 dynamic client registration`() {
        // S091：声明与实现一致——本字段必须有真实端点支撑（OidcDynamicRegistrationController）
        assertEquals("$issuer/oidc/register", config["registration_endpoint"])
    }

    private val config: Map<String, Any>
        get() = newController().getOidcProviderConfiguration()
}
