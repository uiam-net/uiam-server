package net.uiam.connector.weapp

import com.fasterxml.jackson.annotation.JsonProperty
import net.uiam.connector.core.api.ConnectorConfig

/**
 * 微信小程序配置
 *
 * 小程序太阳码扫码登录需要 App ID、App Secret 和原始 ID。
 */
data class WeappConfig(
    @field:JsonProperty("appId")
    val appId: String = "",
    @field:JsonProperty("appSecret")
    val appSecret: String = "",
    @field:JsonProperty("originalId")
    val originalId: String = "",
) : ConnectorConfig()
