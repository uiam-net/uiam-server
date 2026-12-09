package net.uiam.connector.google

import com.fasterxml.jackson.annotation.JsonProperty
import net.uiam.connector.core.api.ConnectorConfig

/**
 * Google OAuth 2.0 配置。
 *
 * 字段对应 Google Cloud Console 创建的 OAuth 2.0 客户端凭证
 * （https://console.cloud.google.com/apis/credentials）。
 * 存储在 `connector_configs.config` JSON 列，由 [net.uiam.connector.google.GoogleProvider.configClass] 反序列化。
 *
 * @property clientId     Google OAuth 客户端 ID（形如 `xxxxx.apps.googleusercontent.com`）
 * @property clientSecret Google OAuth 客户端密钥
 */
data class GoogleConfig(
    @field:JsonProperty("clientId")
    val clientId: String = "",

    @field:JsonProperty("clientSecret")
    val clientSecret: String = "",
) : ConnectorConfig()
