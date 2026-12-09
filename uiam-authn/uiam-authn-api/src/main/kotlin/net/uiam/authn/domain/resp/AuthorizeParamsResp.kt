package net.uiam.authn.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty

/**
 * Authorize 参数验证响应
 */
data class AuthorizeParamsResp(
    val valid: Boolean,

    @field:JsonProperty("app_name")
    val appName: String? = null,

    @field:JsonProperty("app_type")
    val appType: String? = null,

    @field:JsonProperty("space_id")
    val spaceId: String? = null,

    @field:JsonProperty("requires_consent")
    val requiresConsent: Boolean = true,

    val scopes: List<ScopeInfoResp> = emptyList(),

    val error: String? = null,

    @field:JsonProperty("approved_scopes")
    val approvedScopes: List<String> = emptyList()
)

/**
 * Scope 信息
 */
data class ScopeInfoResp(
    val name: String,

    @field:JsonProperty("display_name")
    val displayName: String,

    val description: String
)
