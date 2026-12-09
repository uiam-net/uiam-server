package net.uiam.authn.flow.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty
import net.uiam.authn.domain.resp.UserInfo

/** 认证 flow 会话状态（spec §6.2；UUID-only：零 Long id） */
data class FlowInstanceResp(
    @JsonProperty("flow_token")
    val flowToken: String = "",
    @JsonProperty("state")
    val state: String = "PENDING",
    @JsonProperty("flow")
    val flow: FlowRefResp = FlowRefResp(),
    @JsonProperty("current_stage")
    val currentStage: StageDescriptor? = null,
    @JsonProperty("passed_evidence")
    val passedEvidence: List<String> = emptyList(),
    @JsonProperty("tenant")
    val tenant: FlowTenantRef? = null,
    @JsonProperty("denial_reason")
    val denialReason: String? = null,
    @JsonProperty("result")
    val result: FlowTokenResultResp? = null,
)

data class FlowRefResp(
    @JsonProperty("slug") val slug: String = "",
    @JsonProperty("name") val name: String = "",
    @JsonProperty("designation") val designation: String = "AUTHENTICATION",
)

data class FlowTenantRef(
    @JsonProperty("uuid") val uuid: String = "",
    @JsonProperty("code") val code: String = "",
    @JsonProperty("name") val name: String = "",
)

/** 服务端下发的当前步骤描述（页面按 stageType 映射面板组件） */
data class StageDescriptor(
    @JsonProperty("binding_uuid") val bindingUuid: String = "",
    @JsonProperty("stage_type") val stageType: String = "",
    @JsonProperty("title") val title: String = "",
    @JsonProperty("payload") val payload: StagePayload = StagePayload(),
)

data class StagePayload(
    @JsonProperty("show_tenant_code") val showTenantCode: Boolean = false,
    @JsonProperty("method_options") val methodOptions: List<MethodOptionResp> = emptyList(),
    @JsonProperty("factor_types") val factorTypes: List<String> = emptyList(),
    @JsonProperty("mask_dest") val maskDest: String? = null,
    @JsonProperty("tenants") val tenants: List<FlowTenantRef> = emptyList(),
    @JsonProperty("launch") val launch: StageLaunchResp? = null,
    @JsonProperty("space_id") val spaceId: String? = null,
    @JsonProperty("self_signup_enabled") val selfSignupEnabled: Boolean = false,
    @JsonProperty("tenant_locked") val tenantLocked: Boolean = false,
)

data class MethodOptionResp(
    @JsonProperty("type") val type: String = "",
    @JsonProperty("label") val label: String = "",
    @JsonProperty("connector_type") val connectorType: String? = null,
)

data class StageLaunchResp(
    @JsonProperty("mode") val mode: String = "redirect",
    @JsonProperty("auth_url") val authUrl: String? = null,
    @JsonProperty("sdk_url") val sdkUrl: String? = null,
    @JsonProperty("state") val state: String? = null,
    @JsonProperty("params") val params: Map<String, String> = emptyMap(),
)

data class FlowTokenResultResp(
    @JsonProperty("access_token") val accessToken: String = "",
    @JsonProperty("refresh_token") val refreshToken: String = "",
    @JsonProperty("token_type") val tokenType: String = "Bearer",
    @JsonProperty("expires_in") val expiresIn: Long = 0,
    @JsonProperty("user") val user: UserInfo? = null,
)
