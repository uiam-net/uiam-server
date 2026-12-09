package net.uiam.agent.toolprovider.domain.resp

/**
 * 工具提供方清单同步结果（POST /v1/tool-providers/{uuid}/manifest 同步面）。
 * 计数为本次同步的差异量（Long 计数，非雪花 id）。
 */
data class ToolProviderManifestSyncResp(
    val providerUuid: String,
    val toolsCreated: Long,
    val toolsUpdated: Long,
    val toolsMarkedStale: Long,
    val permissionsSynced: Long,
    val manifestHash: String
)
