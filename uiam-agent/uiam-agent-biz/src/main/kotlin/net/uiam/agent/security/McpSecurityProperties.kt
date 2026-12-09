package net.uiam.agent.security

import org.springframework.boot.context.properties.ConfigurationProperties

/**
 * /mcp 准入安全配置（spec §7 P5）。
 *
 * requireAudience=true 是安全默认；存量调用方未带 aud 的迁移窗口可临时关掉，
 * 但上线后应恢复 true（闭环 spec §7 #1 的资源端校验）。
 */
@ConfigurationProperties(prefix = "uiam.mcp")
data class McpSecurityProperties(
    /** 是否强制校验 aud 包含 resourceIndicator。 */
    var requireAudience: Boolean = true,
    /** 资源指示符（RFC 8707 语义），token 的 aud 必须包含它。 */
    var resourceIndicator: String = "uiam-mcp",
    /** AIC 状态查询缓存 TTL（秒）；token TTL 内的吊销靠此缓存窗口传播。 */
    var aicCacheTtlSeconds: Long = 30
)
