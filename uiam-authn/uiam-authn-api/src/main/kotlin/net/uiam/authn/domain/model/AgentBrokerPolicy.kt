package net.uiam.authn.domain.model

/**
 * 平台级受信任 Broker 客户端策略（Batch 2A）。
 *
 * 挂载在 `authn_applications.custom_client_metadata` 的 `agent_broker_policy` 键下，
 * 经 `UiamRegisteredClientRepository` 加载进 `RegisteredClient.clientSettings`（零 DB 迁移）。
 *
 * 安全不变量：
 * 1. 默认禁用（fail-closed）——未显式配置 `enabled: true` 的客户端无权调用 `/v1/broker/agents`
 *    或在 RFC 8693 Token Exchange 中指定 `target_agent_uuid`；
 * 2. 若配置了 `allowed_audiences`（非空），Broker 换票时请求的 audience 必须落在白名单内；
 * 3. `max_hosted_agents_per_tenant` 限制单租户下该 Broker 可登记的托管数字员工上限，防滥用。
 */
data class AgentBrokerPolicy(
    val enabled: Boolean = false,
    val allowedAudiences: Set<String> = emptySet(),
    val allowDelegationOnBehalfOf: Boolean = true,
    val allowAutonomousIssuance: Boolean = true,
    val maxHostedAgentsPerTenant: Int = DEFAULT_MAX_HOSTED_AGENTS_PER_TENANT,
    val unknownToolMode: String = UNKNOWN_TOOL_POLICY_FALLBACK
) {
    fun isAudienceAllowed(audiences: Collection<String>?): Boolean {
        if (allowedAudiences.isEmpty() || audiences.isNullOrEmpty()) return true
        return audiences.all { it in allowedAudiences }
    }

    companion object {
        const val METADATA_KEY = "agent_broker_policy"
        const val CLIENT_SETTING_KEY = "uiam.agent_broker_policy"
        const val DEFAULT_MAX_HOSTED_AGENTS_PER_TENANT = 500
        const val HARD_MAX_HOSTED_AGENTS_PER_TENANT = 5000
        const val UNKNOWN_TOOL_POLICY_FALLBACK = "POLICY_FALLBACK"
        const val UNKNOWN_TOOL_DENY_BY_DEFAULT = "DENY_BY_DEFAULT"

        @JvmStatic
        fun fromMetadata(metadata: Map<*, *>?): AgentBrokerPolicy? {
            val raw = metadata?.get(METADATA_KEY) as? Map<*, *> ?: return null
            val enabled = raw["enabled"] == true
            if (!enabled) return null

            val allowedAudiences = parseStringSet(raw["allowed_audiences"])
            val allowDelegation = raw["allow_delegation_on_behalf_of"] != false
            val allowAutonomous = raw["allow_autonomous_issuance"] != false
            val maxHosted = when (val m = raw["max_hosted_agents_per_tenant"]) {
                is Number -> m.toInt()
                is String -> m.trim().toIntOrNull() ?: DEFAULT_MAX_HOSTED_AGENTS_PER_TENANT
                else -> DEFAULT_MAX_HOSTED_AGENTS_PER_TENANT
            }.coerceIn(1, HARD_MAX_HOSTED_AGENTS_PER_TENANT)
            val unknownToolMode = raw["unknown_tool_mode"]?.toString()?.trim()?.uppercase()
                ?.takeIf { it == UNKNOWN_TOOL_POLICY_FALLBACK || it == UNKNOWN_TOOL_DENY_BY_DEFAULT }
                ?: UNKNOWN_TOOL_POLICY_FALLBACK

            return AgentBrokerPolicy(
                enabled = true,
                allowedAudiences = allowedAudiences,
                allowDelegationOnBehalfOf = allowDelegation,
                allowAutonomousIssuance = allowAutonomous,
                maxHostedAgentsPerTenant = maxHosted,
                unknownToolMode = unknownToolMode
            )
        }

        private fun parseStringSet(raw: Any?): Set<String> {
            val items = raw as? Collection<*> ?: return emptySet()
            return items.mapNotNull { it?.toString()?.trim()?.takeIf(String::isNotEmpty) }.toSet()
        }
    }
}
