package net.uiam.protocol.oidc.authentication

/**
 * 受信任客户端的 RFC 8693 Token Exchange 扩展 Claim 与 TTL 策略（B9）。
 *
 * 挂载在 `authn_applications.custom_client_metadata` 的 `token_exchange_claim_policy` 键下，
 * 经 [net.uiam.protocol.oidc.repository.UiamRegisteredClientRepository] 加载进
 * `RegisteredClient.clientSettings`（零 DB 迁移）。
 *
 * 安全不变量：
 * 1. 默认禁用——未显式配置的客户端携带任何扩展参数均被忽略；
 * 2. `allowedPrincipalTypes` 仅允许外部执行标记（如 `workflow-runner`、`chat-session`、
 *    `preset-sync`），禁止伪造 UIAM 内置主体类型（`user`/`machine`/`client`/`agent`）；
 * 3. `allowedExtraClaims` 强制剔除 JWT 保留安全键（`sub`/`aud`/`act`/`permissions` 等）；
 *    `tenant_id` 仅当 `allowExternalTenantId=true` 时才允许覆写为外部租户标识（如 SaaS UUID）；
 * 4. 任何命中本策略签发的外锚定执行令牌一律写入 `external_execution=true` claim，
 *    UIAM 自身资源端点（`SecurityConfig` / `SpaceContextFilter`）拒绝该类令牌访问。
 */
data class TokenExchangeClaimPolicy(
    val allowedPrincipalTypes: Set<String> = emptySet(),
    val allowedExtraClaims: Set<String> = emptySet(),
    val allowExternalTenantId: Boolean = false,
    val ttlOverridesSeconds: Map<String, Long> = emptyMap(),
    val maxTtlSeconds: Long = DEFAULT_MAX_TTL_SECONDS
) {
    /** 策略是否实际启用（至少声明了一个受信任的外部 principal_type）。 */
    fun isEnabled(): Boolean = allowedPrincipalTypes.isNotEmpty()

    /** 查询某 principal_type 的覆盖 TTL（秒），受 [maxTtlSeconds] 与 [HARD_MAX_TTL_SECONDS] 双重封顶。 */
    fun resolveTtlOverrideSeconds(principalType: String): Long? {
        val raw = ttlOverridesSeconds[principalType] ?: return null
        if (raw <= 0L) return null
        val cap = maxTtlSeconds.coerceIn(1L, HARD_MAX_TTL_SECONDS)
        return raw.coerceAtMost(cap)
    }

    /** 判断某扩展参数键是否允许写入 JWT（保留键永不允许；`tenant_id` 需额外显式开启）。 */
    fun isExtraClaimAllowed(claimName: String): Boolean {
        if (claimName == "tenant_id") {
            return allowExternalTenantId && "tenant_id" in allowedExtraClaims
        }
        return claimName !in RESERVED_CLAIMS && claimName in allowedExtraClaims
    }

    companion object {
        const val METADATA_KEY = "token_exchange_claim_policy"
        const val CLIENT_SETTING_KEY = "uiam.token_exchange_claim_policy"
        const val EXTERNAL_EXECUTION_CLAIM = "external_execution"

        /** 允许作为扩展表单参数提取的键名白名单（与策略白名单取交集后生效）。 */
        val SUPPORTED_EXTRA_PARAM_NAMES: Set<String> = setOf(
            "principal_type",
            "tenant_id",
            "run_uuid",
            "session_uuid",
            "trace_id"
        )

        /** 单个扩展参数值的最大长度，防止过长 payload 膨胀 JWT。 */
        const val MAX_EXTRA_PARAM_LENGTH = 128

        const val DEFAULT_MAX_TTL_SECONDS = 86_400L
        const val HARD_MAX_TTL_SECONDS = 86_400L

        /** 禁止通过本策略伪造的 UIAM 内置主体类型。 */
        val BUILTIN_PRINCIPAL_TYPES: Set<String> = setOf(
            "user", "machine", "client", "agent"
        )

        /** 永不允许经扩展参数覆写的 JWT 安全保留 claim。 */
        val RESERVED_CLAIMS: Set<String> = setOf(
            "iss", "sub", "aud", "exp", "iat", "nbf", "jti",
            "act", "azp", "client_id", "scope", "permissions",
            "user_id", "membership_id", "membership_uuid",
            "principal_type", "external_execution",
            "tenant_code", "space_id", "space_code", "tier",
            "agent_id", "aic"
        )

        /**
         * 从 `custom_client_metadata` 反序列化后的 Map 解析策略；未配置或非法时返回 null。
         */
        @JvmStatic
        fun fromMetadata(metadata: Map<*, *>?): TokenExchangeClaimPolicy? {
            val raw = metadata?.get(METADATA_KEY) as? Map<*, *> ?: return null
            val principalTypes = parseStringSet(raw["allowed_principal_types"])
                .filter { it !in BUILTIN_PRINCIPAL_TYPES }
                .toSet()
            if (principalTypes.isEmpty()) return null

            val allowExternalTenantId = raw["allow_external_tenant_id"] == true
            val extraClaims = parseStringSet(raw["allowed_extra_claims"])
                .filter { it !in RESERVED_CLAIMS }
                .toSet()

            val ttlMap = mutableMapOf<String, Long>()
            val rawTtl = raw["ttl_overrides_seconds"] as? Map<*, *>
            rawTtl?.forEach { (k, v) ->
                val key = k?.toString()?.trim().orEmpty()
                val seconds = when (v) {
                    is Number -> v.toLong()
                    is String -> v.trim().toLongOrNull()
                    else -> null
                }
                if (key.isNotEmpty() && seconds != null && seconds > 0L) {
                    ttlMap[key] = seconds
                }
            }

            val maxTtl = when (val m = raw["max_ttl_seconds"]) {
                is Number -> m.toLong()
                is String -> m.trim().toLongOrNull() ?: DEFAULT_MAX_TTL_SECONDS
                else -> DEFAULT_MAX_TTL_SECONDS
            }.coerceIn(1L, HARD_MAX_TTL_SECONDS)

            return TokenExchangeClaimPolicy(
                allowedPrincipalTypes = principalTypes,
                allowedExtraClaims = extraClaims,
                allowExternalTenantId = allowExternalTenantId,
                ttlOverridesSeconds = ttlMap,
                maxTtlSeconds = maxTtl
            )
        }

        private fun parseStringSet(raw: Any?): Set<String> {
            val items = raw as? Collection<*> ?: return emptySet()
            return items.mapNotNull { it?.toString()?.trim()?.takeIf(String::isNotEmpty) }.toSet()
        }
    }
}
