package net.uiam.connector.core.security

import org.springframework.boot.context.properties.ConfigurationProperties
import org.springframework.stereotype.Component

/**
 * Connector API 速率限制配置
 *
 * @author UIAM Team
 * @since 2026-04-10
 */
@Component
@ConfigurationProperties(prefix = "uiam.security.ratelimit.connector")
data class RateLimitProperties(
    /** 是否启用速率限制 */
    var enabled: Boolean = true,

    /** 每个维度（IP+Space）每分钟允许的最大请求数 */
    var permitsPerMinute: Int = 30,

    /** 每个维度（IP+Space）每小时允许的最大请求数 */
    var permitsPerHour: Int = 500,
)
