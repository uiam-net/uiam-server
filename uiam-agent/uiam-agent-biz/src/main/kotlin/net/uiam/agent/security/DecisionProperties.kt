package net.uiam.agent.security

import org.springframework.boot.context.properties.ConfigurationProperties

/**
 * 网关决策端点 /v1/decisions 配置。
 *
 * resourceMappings 将原始路径前缀映射为 RFC 8707 resource indicator，
 * 决策响应据此回填 aud 校验所需的指示符；tenantCacheTtlSeconds 控制
 * TenantRefResolver 的 tenant_id → uuid 进程内缓存窗口。
 */
@ConfigurationProperties(prefix = "uiam.decision")
data class DecisionProperties(
    /** 是否启用 /v1/decisions 决策端点。 */
    var enabled: Boolean = true,
    /** 原始路径前缀 → resource indicator（如 "/v1/mcp" → "uiam-mcp"）。 */
    var resourceMappings: Map<String, String> = emptyMap(),
    /** 决策响应是否包含 Act Chain（代理链）信息。 */
    var includeActChain: Boolean = true,
    /** tenant_id → uuid 缓存 TTL（秒）。 */
    var tenantCacheTtlSeconds: Long = 60
) {
    /**
     * 最长前缀匹配 [resourceMappings] 的 key，命中返回对应 indicator，否则 null。
     * 多个 key 同为前缀时取最长者（如 "/v1/mcp" 优先于 "/v1"）。
     */
    fun resolveIndicator(originalPath: String): String? = resourceMappings.entries
        .filter { originalPath.startsWith(it.key) }
        .maxByOrNull { it.key.length }
        ?.value
}
