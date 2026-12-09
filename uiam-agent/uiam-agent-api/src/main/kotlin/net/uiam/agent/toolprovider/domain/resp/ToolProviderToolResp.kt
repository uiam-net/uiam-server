package net.uiam.agent.toolprovider.domain.resp

/**
 * 工具提供方名下的托管工具投影（`GET /admv1/tool-providers/{uuid}/tools`）。
 *
 * UUID-only 外部契约：自标识为 [uuid]，不含任何雪花 Long id。
 */
data class ToolProviderToolResp(
    val uuid: String,
    val name: String,
    val localName: String? = null,
    val displayName: String? = null,
    val description: String? = null,
    val category: String? = null,
    val riskLevel: String = "read",
    val requiredPermission: String? = null,
    val dataClassification: String? = null,
    val outboundProviderCode: String? = null,
    val defaultObligations: Map<String, Any?>? = null,
    val syncStatus: String = "active",
    val status: Int = 1,
)
