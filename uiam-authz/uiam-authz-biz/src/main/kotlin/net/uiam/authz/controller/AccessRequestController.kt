package net.uiam.authz.controller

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
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.authz.domain.req.AccessRequestDecisionReq
import net.uiam.authz.domain.resp.AccessRequestResp
import net.uiam.authz.service.impl.AccessRequestService
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.util.SecurityUtils
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.jooq.extension.PageRequests
import tech.zhenbei.unilibs.jooq.rsql.RsqlFilters

/**
 * 访问申请审批（access-request S7，管理面）。
 *
 * 单级审批 MVP：批准即经 assignToUser 通道完成分配（同事务），拒绝仅置态；
 * 申请人 ≠ 审批人硬守卫。更强的权限码门禁随 P12 permission-gate 铺开。
 *
 * @author UIAM Team
 * @since 2026-09-13
 */
@Tag(name = "🔑 访问审批", description = "角色访问申请的审批与留痕（单级审批）")
@RestController
@RequestMapping("/admv1/access-requests")
class AccessRequestController(
    private val accessRequestService: AccessRequestService
) {

    /** 操作者身份解析（同 RoleController.resolveCreatedBy：人类请求 → M2M claim 兜底） */
    private fun resolveActorId(): Long = RequestContext.getUserId()
        ?: SecurityUtils.getClaim("membership_id")?.let { claim ->
            when (claim) {
                is Number -> claim.toLong()
                is String -> claim.toLongOrNull()
                else -> null
            }
        }
        ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "无法确定操作者身份")

    @Operation(
        summary = "申请列表",
        description = "当前租户的访问申请分页。标准参数：q（命中申请人/角色码/申请理由）、filter（RSQL，selector：status/requester_username/role_code/justification/decided_at/created_at/updated_at）、sort（默认 id desc）、page/size；" +
            "status 为兼容旧参数（大小写不敏感，枚举码 PENDING/APPROVED/REJECTED/CANCELLED），与标准参数合并而非互斥"
    )
    @GetMapping
    fun list(
        @RequestParam(required = false) q: String?,
        @RequestParam(required = false) filter: String?,
        @RequestParam(required = false) sort: String?,
        @RequestParam(required = false) page: Long?,
        @RequestParam(defaultValue = "20") size: Long,
        @RequestParam(required = false) status: String?,
    ): PageResult<AccessRequestResp> {
        val tenantId = RequestContext.requireTenantId()
        // legacy status 并入标准 filter（保留迁移前的大小写归一口径；合并不拒绝：合并不拒绝）
        val effectiveFilter = RsqlFilters.merge(
            filter,
            listOf(
                status?.trim()?.takeIf { it.isNotBlank() }?.let { "status==${it.uppercase()}" }
            )
        )
        return accessRequestService.pageForTenant(
            tenantId = tenantId,
            q = q,
            filter = effectiveFilter,
            sort = sort,
            pageNum = PageRequests.clampPage(page),
            pageSize = PageRequests.clampSize(size),
        )
    }

    @Operation(
        summary = "批准申请",
        description = "批准并完成角色分配（与申请记录同事务，分配失败整体回滚）；不能审批自己发起的申请"
    )
    @PostMapping("/{uuid}/approve")
    @RequiresPermission(value = ["tenant:access_request:decide"])
    fun approve(
        @PathVariable uuid: String,
        @Valid @RequestBody(required = false) request: AccessRequestDecisionReq?,
    ): AccessRequestResp {
        val tenantId = RequestContext.requireTenantId()
        return accessRequestService.approve(
            tenantId = tenantId,
            approverMembershipId = resolveActorId(),
            uuid = uuid,
            decisionNote = request?.decisionNote,
        )
    }

    @Operation(summary = "拒绝申请", description = "拒绝申请（仅置态，不触碰角色）；不能审批自己发起的申请")
    @PostMapping("/{uuid}/reject")
    @RequiresPermission(value = ["tenant:access_request:decide"])
    fun reject(
        @PathVariable uuid: String,
        @Valid @RequestBody(required = false) request: AccessRequestDecisionReq?,
    ): AccessRequestResp {
        val tenantId = RequestContext.requireTenantId()
        return accessRequestService.reject(
            tenantId = tenantId,
            approverMembershipId = resolveActorId(),
            uuid = uuid,
            decisionNote = request?.decisionNote,
        )
    }
}
