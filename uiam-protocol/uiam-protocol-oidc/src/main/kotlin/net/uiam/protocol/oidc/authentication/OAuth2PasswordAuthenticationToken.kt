package net.uiam.protocol.oidc.authentication

import org.springframework.lang.Nullable
import org.springframework.security.core.Authentication
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationGrantAuthenticationToken

/**
 * OAuth2 密码授权模式认证 Token
 * 
 * 表示一个 Password Grant 类型的认证请求
 * 
 * @author UIAM Team
 */
class OAuth2PasswordAuthenticationToken(
    /**
     * 客户端认证主体（已通过客户端认证）
     *
     * 注意：在Password Grant流程中，客户端认证由OAuth2ClientAuthenticationFilter完成，
     * Converter负责从SecurityContextHolder获取已认证的客户端。
     */
    clientPrincipal: Authentication,

    /**
     * 用户名
     */
    val username: String,

    /**
     * 密码
     */
    val password: String,

    /**
     * 租户代码（可选，用于多租户场景）
     */
    @Nullable
    val tenantCode: String?,

    /**
     * 请求的授权范围
     */
    @Nullable
    val scopes: Set<String>?,

    /**
     * 额外参数
     */
    additionalParameters: Map<String, Any>
) : OAuth2AuthorizationGrantAuthenticationToken(
    AuthorizationGrantType("password"),
    clientPrincipal,
    additionalParameters
) {
    /**
     * 客户端认证主体（用于访问已认证的客户端）
     */
    private val principalAuthentication: Authentication = clientPrincipal

    /**
     * 返回凭证（密码）
     */
    override fun getCredentials(): Any = password

    /**
     * 返回主体（客户端认证令牌）
     *
     * 返回客户端认证主体
     */
    override fun getPrincipal(): Any = principalAuthentication
}
