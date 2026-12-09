package net.uiam.authz.controller

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.http.HttpStatus
import org.springframework.web.bind.annotation.ResponseStatus
import org.springframework.web.bind.annotation.RestController
import net.uiam.authz.domain.req.AccessRequestCreateReq
import net.uiam.authz.domain.resp.AccessRequestResp
import net.uiam.authz.service.impl.AccessRequestService
import net.uiam.core.context.RequestContext
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.jooq.extension.PageRequests
import jakarta.validation.Valid

/**
 * 我的访问申请（access-request S7，用户面）。
 *
 * 当前登录用户给自己申请角色、查看进度、撤回 PENDING 申请。
 * 审批在管理面（/admv1/access-requests）。
 *
 * @author UIAM Team
 * @since 2026-09-13
 */
@Tag(name = "👤 我的访问申请", description = "给自己申请角色、查看进度、撤回")
@RestController
@RequestMapping("/v1/user/access-requests")
class UserAccessRequestController(
    private val accessRequestService: AccessRequestService
) {

    @Operation(summary = "发起角色申请", description = "给自己申请指定角色（同角色存在待审申请时拒绝）")
    @ResponseStatus(HttpStatus.CREATED)
    @PostMapping
    fun create(
        @Valid @RequestBody request: AccessRequestCreateReq,
    ): AccessRequestResp {
        val tenantId = RequestContext.requireTenantId()
        return accessRequestService.create(
            tenantId = tenantId,
            requesterMembershipId = RequestContext.requireUserId(),
            roleUuid = request.roleUuid,
            justification = request.justification,
            targetSubjectType = request.targetSubjectType,
            targetMembershipUuid = request.targetMembershipUuid,
            durationMinutes = request.durationMinutes,
        )
    }

    @Operation(
        summary = "我的申请列表",
        description = "当前用户发起的访问申请（分页，默认 id desc）。标准参数：q（命中角色码/申请理由）、filter（RSQL，selector：status/role_code/justification/decided_at/created_at/updated_at）、sort、page/size"
    )
    @GetMapping
    fun listMine(
        @RequestParam(required = false) q: String?,
        @RequestParam(required = false) filter: String?,
        @RequestParam(required = false) sort: String?,
        @RequestParam(required = false) page: Long?,
        @RequestParam(defaultValue = "20") size: Long,
    ): PageResult<AccessRequestResp> {
        val tenantId = RequestContext.requireTenantId()
        return accessRequestService.pageMine(
            tenantId = tenantId,
            requesterMembershipId = RequestContext.requireUserId(),
            q = q,
            filter = filter,
            sort = sort,
            pageNum = PageRequests.clampPage(page),
            pageSize = PageRequests.clampSize(size),
        )
    }

    @Operation(summary = "撤回申请", description = "撤回本人发起且尚未裁定的申请")
    @PostMapping("/{uuid}/cancel")
    fun cancel(@PathVariable uuid: String): AccessRequestResp {
        val tenantId = RequestContext.requireTenantId()
        return accessRequestService.cancel(
            tenantId = tenantId,
            requesterMembershipId = RequestContext.requireUserId(),
            uuid = uuid,
        )
    }
}
