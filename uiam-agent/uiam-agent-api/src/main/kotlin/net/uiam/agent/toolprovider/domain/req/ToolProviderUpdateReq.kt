package net.uiam.agent.toolprovider.domain.req

/**
 * 工具提供方更新请求。`code`/`providerType`/`resourceIndicator` 创建后不可改
 * （运行面 PEP 凭据与清单锚定它们），故不出现在本请求内；其余字段全部可空、
 * 仅更新显式给出的键。
 */
data class ToolProviderUpdateReq(
    val displayName: String? = null,

    val mcpEndpoint: String? = null,

    val restBaseUrl: String? = null,

    val allowedClientTrustLevels: List<String>? = null,

    val allowedScopes: List<String>? = null,

    val requireDpop: Boolean? = null,

    /** 启用状态（值域 0=停用 / 1=启用，其它值 400 validation_error；null = 不改状态）。 */
    val status: Int? = null
)
