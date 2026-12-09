package net.uiam.agent.approval.controller

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import jakarta.validation.Valid
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController
import net.uiam.agent.approval.domain.AgentActionApprovalApproveResp
import net.uiam.agent.approval.domain.AgentActionApprovalDecisionReq
import net.uiam.agent.approval.domain.AgentActionApprovalResp
import org.springframework.beans.factory.ObjectProvider
import net.uiam.agent.approval.service.AgentActionApprovalService
import net.uiam.core.context.RequestContext
import net.uiam.core.repository.MembershipRepository
import tech.zhenbei.unilibs.jooq.extension.PageRequests
import tech.zhenbei.unilibs.rest.pagination.PageResult

@RestController
@RequestMapping("/v1/user/agent-approvals")
@Tag(name = "User Agent Action Approvals", description = "用户确认本人名义（on_behalf_of）的 Agent 动作审批")
class AgentActionApprovalUserController(
    private val approvalService: AgentActionApprovalService,
    private val membershipRepositoryProvider: ObjectProvider<MembershipRepository>? = null
) {
    @GetMapping
    @Operation(summary = "查询待我确认的 Agent 动作审批")
    fun listMine(
        @RequestParam(required = false) status: String?,
        @RequestParam(required = false) page: Long?,
        @RequestParam(defaultValue = "20") size: Long
    ): PageResult<AgentActionApprovalResp> =
        approvalService.pageForApprover(
            tenantId = RequestContext.requireTenantId(),
            membershipId = RequestContext.requireUserId(),
            status = status,
            page = PageRequests.clampPage(page),
            size = PageRequests.clampSize(size)
        )

    @PostMapping("/{id}/approve")
    @Operation(summary = "确认批准并签发一次性 Execution Mandate")
    fun approve(
        @PathVariable id: String,
        @Valid @RequestBody(required = false) req: AgentActionApprovalDecisionReq?
    ): AgentActionApprovalApproveResp {
        val approverId = RequestContext.requireUserId()
        val approverUuid = membershipRepositoryProvider?.ifAvailable?.findMembershipUuidById(approverId)
            ?: RequestContext.getUsername()
        return approvalService.approve(
            tenantId = RequestContext.requireTenantId(),
            approverMembershipId = approverId,
            approverMembershipUuid = approverUuid,
            approvalUuid = id,
            decisionNote = req?.decisionNote,
            enforceApproverMatch = true
        )
    }

    @PostMapping("/{id}/reject")
    @Operation(summary = "拒绝动作请求")
    fun reject(
        @PathVariable id: String,
        @Valid @RequestBody(required = false) req: AgentActionApprovalDecisionReq?
    ): AgentActionApprovalResp {
        val approverId = RequestContext.requireUserId()
        val approverUuid = membershipRepositoryProvider?.ifAvailable?.findMembershipUuidById(approverId)
            ?: RequestContext.getUsername()
        return approvalService.reject(
            tenantId = RequestContext.requireTenantId(),
            approverMembershipId = approverId,
            approverMembershipUuid = approverUuid,
            approvalUuid = id,
            decisionNote = req?.decisionNote,
            enforceApproverMatch = true
        )
    }
}
