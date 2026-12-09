package net.uiam.authn.flow.domain.req

import com.fasterxml.jackson.annotation.JsonProperty

data class FlowInstanceCreateReq(
    @JsonProperty("flow_slug") val flowSlug: String? = null,
    @JsonProperty("client_id") val clientId: String? = null,
    @JsonProperty("app_uuid") val appUuid: String? = null,
    @JsonProperty("tenant_code") val tenantCode: String? = null,
)

/** 统一 execute 请求体：字段按当前 stage_type 校验（spec §6.2），无关注字段忽略 */
data class StageExecuteReq(
    @JsonProperty("identifier") val identifier: String? = null,
    @JsonProperty("password") val password: String? = null,
    @JsonProperty("tenant_code") val tenantCode: String? = null,
    @JsonProperty("code") val code: String? = null,
    @JsonProperty("factor_type") val factorType: String? = null,
    @JsonProperty("method") val method: String? = null,
    @JsonProperty("flow_token") val flowToken: String? = null,
)
