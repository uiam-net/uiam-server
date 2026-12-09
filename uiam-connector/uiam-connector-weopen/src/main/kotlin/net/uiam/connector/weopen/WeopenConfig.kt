package net.uiam.connector.weopen

import com.fasterxml.jackson.annotation.JsonProperty
import net.uiam.connector.core.api.ConnectorConfig

/**
 * 微信开放平台网站应用配置
 *
 * 用于 PC 网站扫码登录，需要开放平台的 App ID 和 App Secret。
 */
data class WeopenConfig(
    @field:JsonProperty("appId")
    val appId: String = "",
    @field:JsonProperty("appSecret")
    val appSecret: String = "",
) : ConnectorConfig()
