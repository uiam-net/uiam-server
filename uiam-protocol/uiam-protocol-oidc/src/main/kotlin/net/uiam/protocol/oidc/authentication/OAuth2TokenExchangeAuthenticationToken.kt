package net.uiam.protocol.oidc.authentication

import org.springframework.lang.Nullable
import org.springframework.security.core.Authentication
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationGrantAuthenticationToken

/**
 * OAuth2 Token Exchange 授权模式认证 Token (RFC 8693)
 *
 * 表示一个 Token Exchange Grant 类型的认证请求。
 *
 * 与 Password Grant 不同，本 Token 不携带用户名密码，而是携带
 * 一个已存在的 subject_token（用户的 JWT）+ 可选的 actor_token（客户端的 JWT），
 * 由 [OAuth2TokenExchangeAuthenticationProvider] 调用 [net.uiam.authn.service.ITokenExchangeService]
 * 完成交换。
 *
 * @author UIAM Team
 */
class OAuth2TokenExchangeAuthenticationToken(
    /**
     * 客户端认证主体（已通过客户端认证）。
     *
     * 客户端认证由 OAuth2ClientAuthenticationFilter 完成，Converter 从
     * SecurityContextHolder 获取已认证的客户端。
     */
    clientPrincipal: Authentication,

    /**
     * Subject Token —— 被交换的原始令牌（通常是用户的 access_token JWT）。
     */
    val subjectToken: String,

    /**
     * Subject Token 类型，例如 `urn:ietf:params:oauth:token-type:access_token`。
     */
    val subjectTokenType: String,

    /**
     * Actor Token —— 执行交换的客户端令牌（可选，用于 delegation 模式）。
     */
    @Nullable
    val actorToken: String?,

    /**
     * Actor Token 类型（可选）。
     */
    @Nullable
    val actorTokenType: String?,

    /**
     * 请求颁发的 Token 类型（可选），例如 `urn:ietf:params:oauth:token-type:access_token`。
     */
    @Nullable
    val requestedTokenType: String?,

    /**
     * 受众限制（可选）。
     */
    @Nullable
    val audience: Set<String>?,

    /**
     * 请求的授权范围（可选）。
     */
    @Nullable
    val scopes: Set<String>?,

    /**
     * 租户代码（可选，用于多租户场景）。
     */
    @Nullable
    val tenantCode: String?,

    /**
     * 额外参数（透传 client_id / client_secret 等）。
     */
    additionalParameters: Map<String, Any>,

    /**
     * 受控的扩展请求参数（如 B9 的 `principal_type` / `tenant_id` / `run_uuid` /
     * `session_uuid` / `trace_id`）。是否生效由客户端的 [TokenExchangeClaimPolicy] 裁决，
     * 未配置策略的客户端携带这些参数会被忽略。
     */
    val requestedExtraClaims: Map<String, String> = emptyMap(),

    /**
     * Batch 2A：Broker 托管型数字员工目标 UUID（`target_agent_uuid` 表单参数）。
     * 仅开启 `agent_broker_policy.enabled=true` 的受信任平台 Client 可指定，用于代表其托管的
     * 特定 `PLATFORM_HOSTED` 数字员工发起委托换票。
     */
    @Nullable
    val targetAgentUuid: String? = null,

    /**
     * RFC 8707 resource indicators（`resource` 表单参数，空格分隔、同名可重复）。
     * token-exchange 无 authorize 存档授权记录，provider 解析规范化后写入
     * details，由 `JwtTokenCustomizer` 兜底走 `ProtectedResourceRegistry` 治理并写 aud。
     */
    @Nullable
    val resources: Set<String>? = null
) : OAuth2AuthorizationGrantAuthenticationToken(
    TOKEN_EXCHANGE_GRANT_TYPE,
    clientPrincipal,
    additionalParameters
) {

    /**
     * 客户端认证主体（用于访问已认证的客户端）。
     */
    private val principalAuthentication: Authentication = clientPrincipal

    /**
     * 返回凭证（subject_token）。
     */
    override fun getCredentials(): Any = subjectToken

    /**
     * 返回主体（客户端认证令牌）。
     */
    override fun getPrincipal(): Any = principalAuthentication

    companion object {
        /**
         * Token Exchange Grant 类型常量（RFC 8693）。
         */
        val TOKEN_EXCHANGE_GRANT_TYPE: AuthorizationGrantType =
            AuthorizationGrantType("urn:ietf:params:oauth:grant-type:token-exchange")

        /**
         * Subject Token 类型：access_token。
         */
        const val SUBJECT_TOKEN_TYPE_ACCESS_TOKEN = "urn:ietf:params:oauth:token-type:access_token"
    }
}
