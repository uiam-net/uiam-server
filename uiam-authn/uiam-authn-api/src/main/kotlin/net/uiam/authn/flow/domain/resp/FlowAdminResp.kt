package net.uiam.authn.flow.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty

data class FlowResp(
    @JsonProperty("uuid") val uuid: String = "",
    @JsonProperty("slug") val slug: String = "",
    @JsonProperty("name") val name: String = "",
    @JsonProperty("designation") val designation: String = "AUTHENTICATION",
    @JsonProperty("enabled") val enabled: Boolean = true,
    @JsonProperty("system") val system: Boolean = false,
    @JsonProperty("stage_count") val stageCount: Int = 0,
)

data class StageResp(
    @JsonProperty("uuid") val uuid: String = "",
    @JsonProperty("name") val name: String = "",
    @JsonProperty("stage_type") val stageType: String = "",
    @JsonProperty("config") val config: Map<String, Any?> = emptyMap(),
    @JsonProperty("enabled") val enabled: Boolean = true,
)

data class PolicyResp(
    @JsonProperty("uuid") val uuid: String = "",
    @JsonProperty("name") val name: String = "",
    @JsonProperty("mode") val mode: String = "REQUIRE",
    @JsonProperty("condition") val condition: String? = null,
    @JsonProperty("enabled") val enabled: Boolean = true,
    @JsonProperty("space_uuid") val spaceUuid: String? = null,
)
