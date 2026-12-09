package net.uiam.agent.outbound.domain.req

import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.Pattern
import jakarta.validation.constraints.Size

data class OutboundProviderCreateReq(
    @field:NotBlank(message = "Provider 编码不能为空")
    @field:Size(max = 64, message = "Provider 编码长度不能超过64个字符")
    @field:Pattern(regexp = "^[a-z0-9-]+$", message = "Provider 编码只能包含小写字母、数字和连字符")
    val code: String,

    @field:NotBlank(message = "展示名不能为空")
    @field:Size(max = 200, message = "展示名长度不能超过200个字符")
    val displayName: String,

    val description: String? = null,

    @field:NotBlank(message = "Provider 类型不能为空")
    @field:Size(max = 32, message = "Provider 类型长度不能超过32个字符")
    val providerType: String,

    @field:Size(max = 24, message = "Grant 隔离模式长度不能超过24个字符")
    val grantIsolationMode: String? = null,

    @field:Size(max = 500)
    val authorizationUrl: String? = null,

    @field:Size(max = 500)
    val tokenUrl: String? = null,

    @field:Size(max = 500)
    val revocationUrl: String? = null,

    @field:Size(max = 256)
    val clientId: String? = null,

    val clientSecret: String? = null,

    val defaultScopes: List<String>? = null,

    val allowedRedirectUris: List<String>? = null,

    @field:Size(max = 256)
    val targetAudience: String? = null,

    val pkceEnabled: Boolean? = true,

    val extraParams: Map<String, Any?>? = null,

    val status: Int? = 1
)

data class OutboundProviderUpdateReq(
    @field:Size(max = 200)
    val displayName: String? = null,

    val description: String? = null,

    @field:Size(max = 24)
    val grantIsolationMode: String? = null,

    @field:Size(max = 500)
    val authorizationUrl: String? = null,

    @field:Size(max = 500)
    val tokenUrl: String? = null,

    @field:Size(max = 500)
    val revocationUrl: String? = null,

    @field:Size(max = 256)
    val clientId: String? = null,

    val clientSecret: String? = null,

    val defaultScopes: List<String>? = null,

    val allowedRedirectUris: List<String>? = null,

    @field:Size(max = 256)
    val targetAudience: String? = null,

    val pkceEnabled: Boolean? = null,

    val extraParams: Map<String, Any?>? = null,

    val status: Int? = null
)
