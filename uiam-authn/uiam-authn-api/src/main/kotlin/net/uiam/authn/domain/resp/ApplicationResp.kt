package net.uiam.authn.domain.resp

import com.fasterxml.jackson.annotation.JsonIgnore
import com.fasterxml.jackson.annotation.JsonProperty
import io.swagger.v3.oas.annotations.media.Schema
import java.io.Serializable
import java.time.OffsetDateTime

/**
 * 应用响应 DTO
 *
 * @author UIAM Team
 */
@Schema(description = "OAuth2/OIDC 应用响应")
data class ApplicationResp(
    @field:Schema(description = "应用ID")
    @field:JsonProperty("id")
    val id: String,

    @field:JsonIgnore
    val internalId: Long? = null,

    @field:Schema(description = "应用编码")
    @field:JsonProperty("code")
    val code: String,

    @field:Schema(description = "应用名称")
    @field:JsonProperty("name")
    val name: String,

    @field:Schema(description = "应用描述")
    @field:JsonProperty("description")
    val description: String?,

    @field:Schema(description = "应用类型", allowableValues = ["WEB", "NATIVE", "SERVICE"])
    @field:JsonProperty("app_type")
    val appType: String,

    @field:Schema(description = "应用认证协议（uiam 作为 IdP 的接入协议）", allowableValues = ["OIDC", "SAML", "HEADER", "LINK", "LDAP_SERVER"])
    @field:JsonProperty("protocol")
    val protocol: String,

    @field:Schema(description = "客户端ID")
    @field:JsonProperty("client_id")
    val clientId: String,

    @field:Schema(description = "所属租户ID")
    @field:JsonProperty("tenant_id")
    val tenantId: String? = null,

    @field:JsonIgnore
    val internalTenantId: Long? = null,

    @field:Schema(description = "重定向URI列表")
    @field:JsonProperty("redirect_uris")
    val redirectUris: List<String>,

    @field:Schema(description = "登出回跳 URI 列表（end_session 白名单）")
    @field:JsonProperty("post_logout_redirect_uris")
    val postLogoutRedirectUris: List<String> = emptyList(),

    @field:Schema(description = "授权类型列表", example = "[\"authorization_code\", \"refresh_token\"]")
    @field:JsonProperty("grant_types")
    val grantTypes: List<String>,

    @field:Schema(description = "授权范围列表", example = "[\"openid\", \"profile\", \"email\"]")
    @field:JsonProperty("scopes")
    val scopes: List<String>,

    @field:Schema(description = "客户端认证方法", example = "[\"client_secret_basic\"]")
    @field:JsonProperty("token_endpoint_auth_method")
    val tokenEndpointAuthMethod: String,

    @field:Schema(description = "应用状态", allowableValues = ["DRAFT", "PENDING", "ACTIVE", "SUSPENDED", "REJECTED"])
    @field:JsonProperty("status")
    val status: String,

    @field:Schema(description = "是否为默认登录应用")
    @field:JsonProperty("is_default_login")
    val isDefaultLogin: Boolean = false,

    @field:Schema(description = "Logo URL")
    @field:JsonProperty("logo_url")
    val logoUrl: String?,

    @field:Schema(description = "主页 URL")
    @field:JsonProperty("home_url")
    val homeUrl: String?,

    @field:Schema(description = "隐私政策 URL")
    @field:JsonProperty("privacy_url")
    val privacyUrl: String?,

    @field:Schema(description = "服务条款 URL")
    @field:JsonProperty("terms_url")
    val termsUrl: String?,

    @field:Schema(description = "审核备注")
    @field:JsonProperty("approval_notes")
    val approvalNotes: String?,

    @field:Schema(description = "已登记公钥 kid 列表（private_key_jwt 客户端认证；空 = 未登记）")
    @field:JsonProperty("jwks_kids")
    val jwksKids: List<String> = emptyList(),

    @field:Schema(description = "refresh token 是否复用（false=轮换，旧 token 一次性）")
    @field:JsonProperty("reuse_refresh_tokens")
    val reuseRefreshTokens: Boolean = false,

    @field:Schema(description = "应用标签/分组", example = "[\"ai-integration\"]")
    @field:JsonProperty("tags")
    val tags: List<String> = emptyList(),

    @field:Schema(description = "托管登录页社交/passkey 入口使用的默认空间 code（可空）", example = "workspace-main")
    @field:JsonProperty("default_space_code")
    val defaultSpaceCode: String? = null,

    @field:Schema(description = "扫码确认登录自定义深链模板（可空，含 {qrToken} 占位）", example = "myapp://qr-confirm?token={qrToken}")
    @field:JsonProperty("qr_confirm_deep_link")
    val qrConfirmDeepLink: String? = null,

    @field:Schema(description = "是否跨租户应用")
    @field:JsonProperty("is_cross_tenant")
    val isCrossTenant: Boolean = false,

    @field:Schema(description = "创建时间")
    @field:JsonProperty("created_at")
    val createdAt: OffsetDateTime,

    @field:Schema(description = "更新时间")
    @field:JsonProperty("updated_at")
    val updatedAt: OffsetDateTime
) : Serializable {
    companion object {
        private const val serialVersionUID = 1L
    }
}
