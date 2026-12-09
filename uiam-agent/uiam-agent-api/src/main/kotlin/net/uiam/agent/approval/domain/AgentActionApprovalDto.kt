package net.uiam.agent.approval.domain

import com.fasterxml.jackson.annotation.JsonIgnore
import jakarta.validation.constraints.Size
import java.time.OffsetDateTime

data class AgentActionApprovalDecisionReq(
    @field:Size(max = 500)
    val decisionNote: String? = null
)

data class AgentActionApprovalResp(
    val id: String,
    @field:JsonIgnore
    val internalId: Long? = null,
    val agentUuid: String? = null,
    val requesterMembershipUuid: String,
    val onBehalfOfMembershipUuid: String? = null,
    val toolName: String,
    val providerCode: String? = null,
    val actionArgsHash: String,
    val actionArgsSummary: String? = null,
    val reason: String? = null,
    val status: String,
    val approverMembershipUuid: String? = null,
    val decisionNote: String? = null,
    val mandateExpiresAt: OffsetDateTime? = null,
    val decidedAt: OffsetDateTime? = null,
    val consumedAt: OffsetDateTime? = null,
    val expiresAt: OffsetDateTime? = null,
    val createdAt: OffsetDateTime? = null
)

data class AgentActionApprovalApproveResp(
    val approval: AgentActionApprovalResp,
    val mandateToken: String,
    val mandateExpiresAt: OffsetDateTime
)
