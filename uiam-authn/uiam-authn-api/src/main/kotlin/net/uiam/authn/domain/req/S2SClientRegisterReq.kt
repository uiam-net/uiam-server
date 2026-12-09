package net.uiam.authn.domain.req

import com.fasterxml.jackson.annotation.JsonProperty

/**
 * S2S 客户端注册请求
 *
 * 用于注册 Server-to-Server (S2S) OAuth2 客户端
 *
 * @author UIAM Team
 */
data class S2SClientRegisterReq(
    /** 客户端 ID (如果不提供，系统自动生成) */
    @field:JsonProperty("client_id")
    val clientId: String? = null,

    /** 客户端密钥 (如果不提供，系统自动生成) */
    @field:JsonProperty("client_secret")
    val clientSecret: String? = null,

    /** 客户端名称 */
    @field:JsonProperty("client_name")
    val clientName: String,

    /** 客户端描述 */
    @field:JsonProperty("description")
    val description: String? = null,

    /** 供应商 ID (可选，用于供应商应用) */
    @field:JsonProperty("supplier_id")
    val supplierId: Long? = null,

    /** 认证方式：client_secret_basic, client_secret_post, private_key_jwt, tls_client_auth */
    @field:JsonProperty("authentication_method")
    val authenticationMethod: String = "client_secret_basic",

    /** Private Key JWT 的 JWK Set (JSON 字符串) */
    @field:JsonProperty("jwk_set")
    val jwkSet: String? = null,

    /** 允许的 scopes (列表) */
    @field:JsonProperty("allowed_scopes")
    val allowedScopes: List<String>? = null,

    /** 最大权限级别：system_admin, tenant_admin, tenant_user */
    @field:JsonProperty("max_permission_level")
    val maxPermissionLevel: String? = null,

    /** 允许的授权类型 (列表) */
    @field:JsonProperty("allowed_grant_types")
    val allowedGrantTypes: List<String>? = listOf("client_credentials", "urn:ietf:params:oauth:grant-type:token-exchange"),

    /** Access Token 有效期（秒） */
    @field:JsonProperty("access_token_validity")
    val accessTokenValidity: Int = 3600,

    /** Refresh Token 有效期（秒） */
    @field:JsonProperty("refresh_token_validity")
    val refreshTokenValidity: Int = 2592000,

    /** 客户端证书指纹 (SHA-256，用于 mTLS) */
    @field:JsonProperty("client_cert_fingerprint")
    val clientCertFingerprint: String? = null,

    /** 回调 URIs (用于授权码流程) */
    @field:JsonProperty("redirect_uris")
    val redirectUris: List<String>? = null
)
