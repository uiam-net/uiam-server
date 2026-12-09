package net.uiam.agent.toolprovider.domain.resp

import java.time.OffsetDateTime

data class ToolProviderResp(
    val uuid: String,
    val code: String,
    val displayName: String,
    val providerType: String,
    val resourceIndicator: String,
    val mcpEndpoint: String? = null,
    val restBaseUrl: String? = null,
    val spaceUuid: String? = null,
    val identitySourceUuid: String? = null,
    val pepApplicationUuid: String? = null,
    val allowedClientTrustLevels: List<String> = emptyList(),
    val allowedScopes: List<String> = emptyList(),
    val requireDpop: Boolean = false,
    val manifestSchemaVersion: String? = null,
    val manifestHash: String? = null,
    val lastSyncedAt: OffsetDateTime? = null,
    val status: Int = 1,
    val toolCount: Long = 0,
    val createdAt: OffsetDateTime? = null,
    val pepCredentials: ToolProviderPepCredentials? = null
)

/**
 * PEP M2M 应用一次性凭据。仅 POST 创建与 rotate-secret 响应非 null（Review Focus 5），
 * 其余读取响应一律为 null——服务端只存哈希，不回显明文；`clientSecret` 为 String
 * （UUID-only 契约无碍）。
 */
data class ToolProviderPepCredentials(
    val clientId: String,
    val clientSecret: String
)
