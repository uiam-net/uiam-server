package net.uiam.protocol.oidc.dcr

import com.fasterxml.jackson.annotation.JsonProperty

/**
 * RFC 7591 §3.2.1 注册信息响应（S091）
 *
 * client_id / client_secret 是 OAuth 外部自然键，不受 UUID-only 规约限制；
 * client_id_issued_at / client_secret_expires_at 为 Long 时间戳（规约豁免项）。
 * 仅回显生效的规范化 metadata；未知/被忽略字段不回显（RFC §3.2.1 允许）。
 *
 * @author UIAM Team
 * @since 2026-09-17
 */
data class DcrClientRegistrationResp(
    @JsonProperty("client_id")
    val clientId: String,

    /** 机密客户端才有；公共客户端（none）无 secret——明文仅本次返回 */
    @JsonProperty("client_secret")
    val clientSecret: String? = null,

    /** 0 = 不过期（本实现 secret 不设过期） */
    @JsonProperty("client_secret_expires_at")
    val clientSecretExpiresAt: Long = 0,

    @JsonProperty("client_id_issued_at")
    val clientIdIssuedAt: Long,

    @JsonProperty("client_name")
    val clientName: String? = null,

    @JsonProperty("redirect_uris")
    val redirectUris: List<String> = emptyList(),

    @JsonProperty("grant_types")
    val grantTypes: List<String> = emptyList(),

    @JsonProperty("token_endpoint_auth_method")
    val tokenEndpointAuthMethod: String,

    /** 空格分隔（RFC 6736 口径） */
    @JsonProperty("scope")
    val scope: String
)
