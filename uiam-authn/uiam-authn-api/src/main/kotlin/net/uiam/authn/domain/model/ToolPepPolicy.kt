package net.uiam.authn.domain.model

/**
 * 工具 PEP（Policy Enforcement Point）客户端策略（UTIS v1）。
 *
 * 挂载在 `authn_applications.custom_client_metadata` 的 `tool_pep_policy` 键下
 * （零 DB 迁移），约束应用作为工具集成方时的能力边界：
 *
 * 安全不变量：
 * 1. 默认禁用（fail-closed）——未显式配置 `enabled: true` 的应用不具备任何工具 PEP 能力；
 * 2. `allowed_provider_codes` 非空时，应用只能对接白名单内的工具提供方（空集 = 不限制）；
 * 3. `allow_manifest_sync` / `allow_pdp_delegated_check` / `allow_outbound_token_broker`
 *    逐项开关清单同步、PDP 委托校验与出站换票能力；
 * 4. `accepted_resource_indicators` 非空时，请求的 RFC 8707 resource indicator 必须落在白名单内
 *    （空集 = 不限制）。
 */
data class ToolPepPolicy(
    val enabled: Boolean = false,
    val allowedProviderCodes: Set<String> = emptySet(),
    val allowManifestSync: Boolean = true,
    val allowPdpDelegatedCheck: Boolean = true,
    val allowOutboundTokenBroker: Boolean = true,
    val acceptedResourceIndicators: Set<String> = emptySet()
) {
    companion object {
        const val METADATA_KEY = "tool_pep_policy"
        const val CLIENT_SETTING_KEY = "uiam.tool_pep_policy"

        @JvmStatic
        fun fromMetadata(metadata: Map<*, *>?): ToolPepPolicy? {
            val raw = metadata?.get(METADATA_KEY) as? Map<*, *> ?: return null
            val enabled = raw["enabled"] == true
            if (!enabled) return null

            return ToolPepPolicy(
                enabled = true,
                allowedProviderCodes = parseStringSet(raw["allowed_provider_codes"]),
                allowManifestSync = raw["allow_manifest_sync"] != false,
                allowPdpDelegatedCheck = raw["allow_pdp_delegated_check"] != false,
                allowOutboundTokenBroker = raw["allow_outbound_token_broker"] != false,
                acceptedResourceIndicators = parseStringSet(raw["accepted_resource_indicators"])
            )
        }

        private fun parseStringSet(raw: Any?): Set<String> {
            val items = raw as? Collection<*> ?: return emptySet()
            return items.mapNotNull { it?.toString()?.trim()?.takeIf(String::isNotEmpty) }.toSet()
        }
    }
}
