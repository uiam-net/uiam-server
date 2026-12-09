package net.uiam.agent.toolprovider.domain.req

import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.Size

data class ToolProviderCreateReq(
    @field:NotBlank(message = "工具提供方编码不能为空")
    @field:Size(max = 64, message = "工具提供方编码长度不能超过64个字符")
    val code: String,

    @field:NotBlank(message = "展示名不能为空")
    val displayName: String,

    @field:NotBlank(message = "Provider 类型不能为空")
    val providerType: String,

    @field:NotBlank(message = "资源指示符不能为空")
    val resourceIndicator: String,

    val mcpEndpoint: String? = null,

    val restBaseUrl: String? = null,

    val identitySourceUuid: String? = null,

    val allowedClientTrustLevels: List<String>? = null,

    val allowedScopes: List<String>? = null,

    val requireDpop: Boolean = false,

    val createPepApplication: Boolean = true
)
