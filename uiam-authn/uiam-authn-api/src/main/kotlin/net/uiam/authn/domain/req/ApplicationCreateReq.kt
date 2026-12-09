package net.uiam.authn.domain.req

import com.fasterxml.jackson.annotation.JsonIgnore
import com.fasterxml.jackson.annotation.JsonProperty
import io.swagger.v3.oas.annotations.media.Schema
import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.Pattern
import jakarta.validation.constraints.Size

/**
 * 创建应用请求
 *
 * @author UIAM Team
 */
@Schema(description = "创建OAuth2/OIDC应用请求")
data class ApplicationCreateReq(
    @field:Schema(description = "应用编码", example = "my-app")
    @field:NotBlank(message = "应用编码不能为空")
    @field:Pattern(regexp = "^[a-z0-9-]+$", message = "应用编码只能包含小写字母、数字和连字符")
    @field:JsonProperty("code")
    val code: String,

    @field:Schema(description = "应用名称", example = "My Application")
    @field:NotBlank(message = "应用名称不能为空")
    @field:Size(max = 100, message = "应用名称长度不能超过100个字符")
    @field:JsonProperty("name")
    val name: String,

    @field:Schema(description = "应用描述", example = "这是一个示例应用")
    @field:Size(max = 500, message = "应用描述长度不能超过500个字符")
    @field:JsonProperty("description")
    val description: String?,

    @field:Schema(description = "应用类型", allowableValues = ["WEB", "SPA", "NATIVE", "SERVICE"], example = "WEB")
    @field:NotBlank(message = "应用类型不能为空")
    @field:JsonProperty("app_type")
    val appType: String,

    @field:Schema(description = "重定向URI列表（M2M 不需要）", example = "[\"http://localhost:3000/callback\"]")
    @field:JsonProperty("redirect_uris")
    val redirectUris: List<String> = emptyList(),

    @field:Schema(description = "登出回跳 URI 列表（OIDC end_session 的 post_logout_redirect_uri 白名单，006）", example = "[\"https://rp.example.com/post-logout\"]")
    @field:JsonProperty("post_logout_redirect_uris")
    val postLogoutRedirectUris: List<String> = emptyList(),

    @field:Schema(description = "授权类型列表（M2M 默认 client_credentials）", example = "[\"authorization_code\", \"refresh_token\"]")
    @field:JsonProperty("grant_types")
    val grantTypes: List<String> = emptyList(),

    @field:Schema(description = "授权范围列表", example = "[\"openid\", \"profile\", \"email\"]")
    @field:JsonProperty("scopes")
    val scopes: List<String> = emptyList(),

    @field:Schema(description = "客户端认证方法", allowableValues = ["none", "client_secret_basic", "client_secret_post", "client_secret_jwt", "private_key_jwt"], example = "client_secret_basic")
    @field:JsonProperty("token_endpoint_auth_method")
    val tokenEndpointAuthMethod: String = "client_secret_basic",

    @field:Schema(description = "refresh token 是否复用（false=轮换，旧 token 一次性；默认 false）", example = "false")
    @field:JsonProperty("reuse_refresh_tokens")
    val reuseRefreshTokens: Boolean? = null,

    @field:Schema(description = "是否为默认登录应用", example = "false")
    @field:JsonProperty("is_default_login")
    val isDefaultLogin: Boolean = false,

    @field:Schema(description = "Logo URL", example = "https://example.com/logo.png")
    @field:Size(max = 500, message = "Logo URL长度不能超过500个字符")
    @field:JsonProperty("logo_url")
    val logoUrl: String?,

    @field:Schema(description = "主页 URL", example = "https://example.com")
    @field:Size(max = 500, message = "主页URL长度不能超过500个字符")
    @field:JsonProperty("home_url")
    val homeUrl: String?,

    @field:Schema(description = "隐私政策 URL", example = "https://example.com/privacy")
    @field:Size(max = 500, message = "隐私政策URL长度不能超过500个字符")
    @field:JsonProperty("privacy_url")
    val privacyUrl: String?,

    @field:Schema(description = "服务条款 URL", example = "https://example.com/terms")
    @field:Size(max = 500, message = "服务条款URL长度不能超过500个字符")
    @field:JsonProperty("terms_url")
    val termsUrl: String?,

    @field:Schema(description = "应用标签/分组", example = "[\"ai-integration\"]")
    @field:Size(max = 20, message = "标签数量不能超过20个")
    @field:JsonProperty("tags")
    val tags: List<String> = emptyList(),

    @field:Schema(description = "托管登录页社交/passkey 入口使用的默认空间 code（可空）", example = "workspace-main")
    @field:Size(max = 64, message = "默认空间code长度不能超过64个字符")
    @field:JsonProperty("default_space_code")
    val defaultSpaceCode: String? = null,

    @field:Schema(description = "扫码确认登录自定义深链模板（可空，含 {qrToken} 占位）", example = "myapp://qr-confirm?token={qrToken}")
    @field:Size(max = 512, message = "扫码确认深链长度不能超过512个字符")
    @field:JsonProperty("qr_confirm_deep_link")
    val qrConfirmDeepLink: String? = null,

    @field:Schema(description = "是否跨租户应用（允许任意租户用户通过 Portal/OIDC 登录）", example = "false")
    @field:JsonProperty("is_cross_tenant")
    val isCrossTenant: Boolean = false,

    /** 内部参数：M2M 载体自动创建 membership 时的 space_id（默认 0） */
    @field:JsonIgnore
    val spaceId: Long? = null,

    /** 内部参数：M2M 载体自动创建 membership 时的 member_type（默认 SERVICE_ACCOUNT，Agent 传 AGENT） */
    @field:JsonIgnore
    val serviceAccountMemberType: String? = null,

    /** 内部参数：嵌入式自举预置的 client secret 明文（仅服务端内部调用携带，替代随机生成；HTTP 契约零变化） */
    @field:JsonIgnore
    val presetClientSecret: String? = null,

    /** 内部参数：嵌入式自举预置的 custom_client_metadata JSON（仅服务端内部调用携带；HTTP 契约零变化） */
    @field:JsonIgnore
    val presetCustomClientMetadata: String? = null
)
