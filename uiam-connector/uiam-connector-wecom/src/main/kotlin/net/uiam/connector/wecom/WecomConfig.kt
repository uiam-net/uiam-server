package net.uiam.connector.wecom

import com.fasterxml.jackson.annotation.JsonProperty
import net.uiam.connector.core.api.ConnectorConfig

data class WecomConfig(
    @field:JsonProperty("corpId")
    val corpId: String = "",
    @field:JsonProperty("agentId")
    val agentId: Int = 0,
    @field:JsonProperty("secret")
    val secret: String = "",
) : ConnectorConfig()
