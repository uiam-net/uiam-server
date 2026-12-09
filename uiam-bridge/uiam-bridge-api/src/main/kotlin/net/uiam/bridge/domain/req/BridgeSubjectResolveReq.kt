package net.uiam.bridge.domain.req

import com.fasterxml.jackson.annotation.JsonProperty
import jakarta.validation.constraints.NotBlank

/**
 * 主体解析请求（Agent PDP → POST /v1/bridge/sources/{uuid}/resolve-subject）
 *
 * @author UIAM Team
 */
data class BridgeSubjectResolveReq(

    /** 待解析的成员关系 uuid */
    @field:NotBlank(message = "membership_uuid 不能为空")
    @field:JsonProperty("membership_uuid")
    val membershipUuid: String,

    /** 发起调用的 Agent uuid（审计留痕用，可空） */
    @field:JsonProperty("agent_uuid")
    val agentUuid: String? = null,
)
