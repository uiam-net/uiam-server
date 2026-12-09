package net.uiam.agent.toolprovider

import java.time.OffsetDateTime

/**
 * `agent_tool_providers` 行映照（UTIS v1，照 [net.uiam.agent.outbound.repository.OutboundProviderRecord] 形态）。
 *
 * `allowedClientTrustLevels`/`allowedScopes` 落 JSON 数组字符串（text 列）；
 * `pepApplicationId` 是 PEP M2M 应用内部 id（雪花，不出网——出网一律 uuid 双查）。
 *
 * @author UIAM Team
 */
data class ToolProviderRecord(
    var id: Long? = null,
    var uuid: String? = null,
    var tenantId: Long? = null,
    var spaceId: Long? = null,
    var code: String? = null,
    var displayName: String? = null,
    var providerType: String? = null,
    var resourceIndicator: String? = null,
    var mcpEndpoint: String? = null,
    var restBaseUrl: String? = null,
    var pepApplicationId: Long? = null,
    var identitySourceId: Long? = null,
    var allowedClientTrustLevels: String? = null,
    var allowedScopes: String? = null,
    var requireDpop: Boolean = false,
    var manifestSchemaVersion: String? = null,
    var manifestHash: String? = null,
    var lastSyncedAt: OffsetDateTime? = null,
    var status: Int = 1,
    var createdBy: Long? = null,
    var updatedBy: Long? = null,
    var createdAt: OffsetDateTime? = null,
    var updatedAt: OffsetDateTime? = null
)
