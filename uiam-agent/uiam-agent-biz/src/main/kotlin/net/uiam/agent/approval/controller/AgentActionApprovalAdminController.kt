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
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.core.context.RequestContext
import net.uiam.core.repository.MembershipRepository
import tech.zhenbei.unilibs.jooq.extension.PageRequests
import tech.zhenbei.unilibs.rest.pagination.PageResult

@RestController
@RequestMapping("/admv1/agent-approvals")
@Tag(name = "Agent Action Approvals Admin", description = "数字员工动作级 HITL 审批台（签发单次 Execution Mandate）")
class AgentActionApprovalAdminController(
    private val approvalService: AgentActionApprovalService,
    private val membershipRepositoryProvider: ObjectProvider<MembershipRepository>? = null
) {
    @GetMapping
    @Operation(summary = "分页查询租户动作级审批单")
    fun page(
        @RequestParam(required = false) status: String?,
        @RequestParam(required = false) page: Long?,
        @RequestParam(defaultValue = "20") size: Long
    ): PageResult<AgentActionApprovalResp> =
        approvalService.pageByTenant(
            tenantId = RequestContext.requireTenantId(),
            status = status,
            page = PageRequests.clampPage(page),
            size = PageRequests.clampSize(size)
        )

    @GetMapping("/{id}")
    @Operation(summary = "查询动作审批单详情")
    fun get(@PathVariable id: String): AgentActionApprovalResp =
        approvalService.getByUuid(RequestContext.requireTenantId(), id)

    @PostMapping("/{id}/approve")
    @RequiresPermission(value = ["tenant:agent:update"])
    @Operation(summary = "批准动作请求并签发一次性 Execution Mandate")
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
            decisionNote = req?.decisionNote
        )
    }

    @PostMapping("/{id}/reject")
    @RequiresPermission(value = ["tenant:agent:update"])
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
            decisionNote = req?.decisionNote
        )
    }
}
