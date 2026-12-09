package net.uiam.agent.toolprovider.domain.resp

/**
 * 工具发现响应（运行面 GET 发现目录）。`data` 元素内嵌
 * [ToolProviderDiscoverItem] 随字段自然展开。
 */
data class ToolProviderDiscoverResp(
    val data: List<ToolProviderDiscoverItem>
)

/** 发现目录单条：仅暴露路由所需摘要，不含策略与凭据字段。 */
data class ToolProviderDiscoverItem(
    val code: String,
    val displayName: String,
    val providerType: String,
    val resourceIndicator: String,
    val mcpEndpoint: String? = null,
    val restBaseUrl: String? = null,
    val toolCount: Long = 0
)
