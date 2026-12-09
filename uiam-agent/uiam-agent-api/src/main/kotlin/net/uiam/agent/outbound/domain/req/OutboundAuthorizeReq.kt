package net.uiam.agent.outbound.domain.req

import jakarta.validation.Valid
import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.Size
import net.uiam.agent.decision.ProgrammaticDecisionContext

data class OutboundAuthorizeReq(
    @field:NotBlank(message = "tool_name 不能为空")
    @field:Size(max = 128)
    val toolName: String,

    @field:Size(max = 64)
    val providerCode: String? = null,

    val agentUuid: String? = null,

    val subjectMembershipUuid: String? = null,

    val requiredScopes: List<String>? = null,

    val actionArgs: Map<String, Any?>? = null,

    @field:Size(max = 500)
    val redirectUri: String? = null,

    @field:Size(max = 128)
    val bizRef: String? = null,

    /** 动作级 HITL 批准后签发的短效一次性 Execution Mandate */
    @field:Size(max = 256)
    val mandateToken: String? = null,

    /** 工具风险级：read / write / destructive / external_egress（缺省 read） */
    @field:Size(max = 32)
    val toolRiskLevel: String? = null,

    @field:Size(max = 64)
    val toolCategory: String? = null,

    /** 调用上下文（与 POST /v1/authz/decisions 同构）；未带 biz_ref 时回落顶层 biz_ref */
    @field:Valid
    val context: ProgrammaticDecisionContext? = null
)

data class OutboundOAuthStartReq(
    val agentUuid: String? = null,
    val scopes: List<String>? = null,
    @field:Size(max = 500)
    val redirectUri: String? = null
)

data class OutboundOAuthCallbackReq(
    @field:NotBlank(message = "code 不能为空")
    val code: String,
    @field:NotBlank(message = "state 不能为空")
    val state: String
)
