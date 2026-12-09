package net.uiam.protocol.oidc.config

import org.springframework.boot.context.properties.EnableConfigurationProperties
import org.springframework.context.annotation.Configuration

/**
 * JWK Source 配置
 *
 * 应用级 JWK Source 的实现与缓存见 [ApplicationJwkSource]（2026-09-02 起：
 * 进程内缓存 TTL 300s + ACTIVE/PASSIVE 双 key 发布 + 轮换事件失效）。
 *
 * @author UIAM Team
 */
@Configuration
@EnableConfigurationProperties(OAuth2Properties::class)
open class JwkSourceConfig(
    private val oauth2Properties: OAuth2Properties
) {
    // 系统级全局 JWK 已移除，统一使用应用级密钥（见 ApplicationJwkSource）
}
