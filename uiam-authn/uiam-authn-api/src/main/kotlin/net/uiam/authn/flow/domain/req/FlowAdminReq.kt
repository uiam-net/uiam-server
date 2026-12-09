package net.uiam.authn.flow.domain.req

import com.fasterxml.jackson.annotation.JsonProperty

data class CreateFlowReq(
    @field:jakarta.validation.constraints.NotBlank val name: String = "",
    @field:jakarta.validation.constraints.NotBlank val slug: String = "",
    val designation: String = "AUTHENTICATION",
    val enabled: Boolean = true,
    val description: String? = null,
)

data class CreateStageReq(
    @field:jakarta.validation.constraints.NotBlank val name: String = "",
    @field:jakarta.validation.constraints.NotBlank val stageType: String = "",
    val config: Map<String, Any?>? = null,
    val enabled: Boolean = true,
)

data class CreatePolicyReq(
    @field:jakarta.validation.constraints.NotBlank val name: String = "",
    val mode: String = "REQUIRE",
    val condition: String? = null,
    @JsonProperty("space_uuid") val spaceUuid: String? = null,
    val enabled: Boolean = true,
)

data class BindStageReq(
    @field:jakarta.validation.constraints.NotBlank @JsonProperty("stage_uuid") val stageUuid: String = "",
    @field:jakarta.validation.constraints.NotNull @JsonProperty("order_num") val orderNum: Int,
)

data class BindPolicyReq(
    @field:jakarta.validation.constraints.NotBlank @JsonProperty("policy_uuid") val policyUuid: String = "",
    @JsonProperty("stage_binding_uuid") val stageBindingUuid: String? = null,
    val negate: Boolean = false,
)

data class BindAppFlowReq(
    @field:jakarta.validation.constraints.NotBlank @JsonProperty("app_uuid") val appUuid: String = "",
    @field:jakarta.validation.constraints.NotBlank val designation: String = "AUTHENTICATION",
    @field:jakarta.validation.constraints.NotBlank @JsonProperty("flow_slug") val flowSlug: String = "",
)
