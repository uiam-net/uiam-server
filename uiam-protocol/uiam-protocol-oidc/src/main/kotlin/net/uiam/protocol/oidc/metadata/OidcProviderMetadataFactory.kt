package net.uiam.protocol.oidc.metadata

import org.springframework.security.oauth2.server.authorization.context.AuthorizationServerContextHolder
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings

/**
 * OIDC/OAuth2 提供者元数据的单一事实源（S091）
 *
 * /v1 手写 discovery 与根路径（/.well-known/oauth-authorization-server、
 * /.well-known/openid-configuration）注入 filter 共用同一份字段构建，
 * 保证 discovery 声明与实现一致（S091 验收：声明必须有真实端点支撑）。
 *
 * @author UIAM Team
 * @since 2026-09-17
 */
object OidcProviderMetadataFactory {

    /** RFC 7591 注册端点路径（与 OidcDynamicRegistrationController @PostMapping 一致） */
    const val REGISTRATION_ENDPOINT_PATH = "/oidc/register"

    fun build(settings: AuthorizationServerSettings): Map<String, Any> {
        val issuer = AuthorizationServerContextHolder.getContext()?.issuer
            ?: settings.issuer.orEmpty()
        return mapOf(
            "issuer" to issuer,
            "authorization_endpoint" to issuer + settings.authorizationEndpoint,
            "token_endpoint" to issuer + settings.tokenEndpoint,
            "jwks_uri" to issuer + settings.jwkSetEndpoint,
            "introspection_endpoint" to issuer + settings.tokenIntrospectionEndpoint,
            "revocation_endpoint" to issuer + settings.tokenRevocationEndpoint,
            "userinfo_endpoint" to issuer + settings.oidcUserInfoEndpoint,
            "end_session_endpoint" to issuer + settings.oidcLogoutEndpoint,
            // 092：设备授权端点（RFC 8628 §3.1），CLI/输入受限设备的发现入口
            "device_authorization_endpoint" to issuer + settings.deviceAuthorizationEndpoint,
            // S091：RFC 7591 动态客户端注册（IAT 门槛 + 受限开放注册双轨）
            "registration_endpoint" to issuer + REGISTRATION_ENDPOINT_PATH,
            "response_types_supported" to listOf("code", "token", "id_token", "code token", "code id_token", "token id_token"),
            "grant_types_supported" to listOf(
                "authorization_code",
                "client_credentials",
                "refresh_token",
                "password",
                // Token Exchange（RFC 8693）：converter/provider 已接线（039 核实已落地，discovery 此前漏声明）
                "urn:ietf:params:oauth:grant-type:token-exchange",
                // 设备授权流程（RFC 8628）：createDeviceClient() 已支持，需在 discovery 中声明才能被客户端发现
                "urn:ietf:params:oauth:grant-type:device_code"
            ),
            // 093：none = 公共客户端（SPA/移动端/CLI），认证方式映射与创建链路已支持
            "token_endpoint_auth_methods_supported" to listOf("client_secret_basic", "client_secret_post", "client_secret_jwt", "private_key_jwt", "none"),
            // PKCE (RFC 7636)：public client（SPA/移动 App）强制 S256，需声明以便客户端识别
            "code_challenge_methods_supported" to listOf("S256"),
            // 054：与 uiam_scopes 平台预置种子（tenant 0）保持一致（scope 目录见 /admv1/scopes）
            "scopes_supported" to listOf("openid", "profile", "email", "offline_access", "crm.read", "crm.write"),
            "subject_types_supported" to listOf("public"),
            "id_token_signing_alg_values_supported" to listOf("RS256"),
            // 标准 OIDC claims + uiam 业务 claims（tenant_id/space_id 等已写入 JWT）
            "claims_supported" to listOf(
                "sub", "name", "preferred_username", "given_name", "family_name",
                "email", "email_verified", "zoneinfo", "locale", "updated_at",
                // uiam 业务 claims（见 JwtTokenCustomizerConfig）
                "user_id", "membership_id", "tenant_id", "space_id", "tier", "space_code"
            ),
            // uiam 当前未实现 RFC 9101 的 request_uri/JAR，显式声明为 false 避免客户端误用
            "request_parameter_supported" to false,
        )
    }
}
