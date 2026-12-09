package net.uiam.protocol.oidc.dcr

import com.fasterxml.jackson.annotation.JsonIgnoreProperties
import com.fasterxml.jackson.annotation.JsonProperty

/**
 * RFC 7591 client metadata 请求体（接受的子集）
 *
 * 未知字段一律忽略（RFC 7591 §2.6：server MAY ignore），响应只回显生效的规范化 metadata。
 *
 * @author UIAM Team
 * @since 2026-09-17
 */
@JsonIgnoreProperties(ignoreUnknown = true)
data class DcrRegistrationReq(
    @JsonProperty("client_name")
    val clientName: String? = null,

    @JsonProperty("redirect_uris")
    val redirectUris: List<String> = emptyList(),

    /** RFC 默认 client_secret_basic；MCP 场景预期 none（公共客户端 + 强制 PKCE） */
    @JsonProperty("token_endpoint_auth_method")
    val tokenEndpointAuthMethod: String? = null,

    @JsonProperty("grant_types")
    val grantTypes: List<String> = emptyList(),

    /** 空格分隔字符串（RFC 6736 口径） */
    @JsonProperty("scope")
    val scope: String? = null,

    /** native | web（rmcp 会携带 application_type=native，SEP-837） */
    @JsonProperty("application_type")
    val applicationType: String? = null,

    @JsonProperty("post_logout_redirect_uris")
    val postLogoutRedirectUris: List<String> = emptyList()
)
