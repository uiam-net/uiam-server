package net.uiam.agent.toolprovider.domain.req

/**
 * 工具提供方清单申报请求（UTIS v1，`utis/1.0`）。
 *
 * 字段集对齐规格 §4.4 请求体逐键；`permissions`/`tools` 内嵌成员随字段自然展开。
 */
data class ToolProviderManifestReq(
    val schemaVersion: String = "utis/1.0",

    val providerType: String,

    val displayName: String,

    val resourceIndicator: String,

    val mcpEndpoint: String? = null,

    val restBaseUrl: String? = null,

    val spaceCode: String = "default",

    val permissions: List<ManifestPermission> = emptyList(),

    val tools: List<ManifestTool> = emptyList()
)

/** 清单申报的权限条目（`group` 为可选权限分组名）。 */
data class ManifestPermission(
    val code: String,
    val name: String,
    val group: String? = null
)

/**
 * 清单申报的工具条目。`riskLevel` 缺省 `read`；`inputSchema`/`defaultObligations`
 * 为透传 JSON 结构（服务端不解释内部键）。
 */
data class ManifestTool(
    val name: String,
    val localName: String? = null,
    val displayName: String? = null,
    val description: String? = null,
    val category: String? = null,
    val riskLevel: String = "read",
    val requiredPermission: String? = null,
    val dataClassification: String? = null,
    val outboundProviderCode: String? = null,
    val inputSchema: Map<String, Any?>? = null,
    val defaultObligations: Map<String, Any?>? = null
)
