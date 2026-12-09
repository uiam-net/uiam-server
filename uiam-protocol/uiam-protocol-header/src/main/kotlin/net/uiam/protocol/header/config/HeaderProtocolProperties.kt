package net.uiam.protocol.header.config

import org.springframework.boot.context.properties.ConfigurationProperties

/**
 * Header 协议配置属性（app-protocol-adapter task-7）
 */
@ConfigurationProperties(prefix = "uiam.protocol.header")
data class HeaderProtocolProperties(
    /**
     * 是否启用 Header 协议端点（userinfo + oauth2-proxy 配置生成）
     */
    var enabled: Boolean = true
)
