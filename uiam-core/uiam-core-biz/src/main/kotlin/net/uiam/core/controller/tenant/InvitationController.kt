package net.uiam.core.controller.tenant

import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.rest.pagination.toPageAll
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.core.controller.BaseController
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.resp.SpaceInvitationResp
import net.uiam.core.exception.throwError
import net.uiam.core.service.space.ISpaceInvitationService
import net.uiam.core.service.user.ISpaceService
import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.http.HttpStatus
import org.springframework.web.bind.annotation.*
import java.time.OffsetDateTime

/**
 * 租户管理员 - 邀请管理 Controller
 *
 * 提供空间邀请链接的创建、查询和禁用功能。
 * 用于 EIAM 模式下管理员通过邀请码邀请新成员加入空间。
 *
 * 路径前缀：/admv1/invitations
 *
 * @author UIAM Team
 * @since 2026-04-21
 */
@Tag(name = "📨 邀请管理", description = "空间邀请链接创建、查询和禁用")
@RestController
@RequestMapping("/admv1/invitations")
class InvitationController(
    private val spaceInvitationService: ISpaceInvitationService,
    private val spaceService: ISpaceService
) : BaseController() {

    private fun requireSpaceInternalId(spaceId: String): Long {
        val currentTenantId = RequestContext.getTenantId()
            ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的租户ID")
        val space = spaceService.getByUuid(spaceId)
            ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的空间ID: $spaceId")
        // 防跨租户（REST 标准 §五.7，2026-10-03 P0 加固）：spaceId 是客户端传入的定位符，
        // 必须校验归属租户——仓储 listSpaceInvitationsBySpaceId 只按 space_id 过滤、无租户基线，
        // 漏检即可凭他租户空间 uuid 读写邀请（邀请被接受时还会把成员写进他租户空间）。
        // X-Space-Id 头路径已由 SpaceContextFilter.bindTenantOrFail 校验，此处补齐显式参数路径。
        if (space.internalTenantId == null || space.internalTenantId != currentTenantId) {
            throwError(ErrorCodeEnum.TENANT_MISMATCH, "空间不属于当前租户: $spaceId")
        }
        return space.internalId
            ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的空间ID: $spaceId")
    }

    /**
     * 创建空间邀请
     *
     * POST /admv1/invitations
     */
    @ResponseStatus(HttpStatus.CREATED)
    @PostMapping
    @RequiresPermission(value = ["tenant:invitation:create"])
    @Operation(summary = "创建邀请链接", description = "为当前空间创建一个邀请链接")
    fun createInvitation(@RequestBody request: CreateInvitationRequest): SpaceInvitationResp {
        val spaceId = request.spaceId?.let(::requireSpaceInternalId)
            ?: RequestContext.getSpaceId()
            ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "未指定空间ID，请提供 spaceId 或设置 X-Space-Id 请求头")
        val tenantId = RequestContext.getTenantId()
            ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的租户ID")
        val createdBy = RequestContext.getUserId()

        return spaceInvitationService.createInvitation(
            spaceId = spaceId,
            tenantId = tenantId,
            memberType = request.memberType ?: "staff",
            email = request.email,
            maxUses = request.maxUses ?: 1,
            expiresAt = request.expiresAt,
            createdBy = createdBy
        )
    }

    /**
     * 查询当前空间的邀请列表
     *
     * GET /admv1/invitations
     */
    @GetMapping
    @Operation(summary = "查询邀请列表", description = "查询当前空间下的所有邀请链接")
    fun listInvitations(
        @RequestParam(name = "space_id", required = false) spaceIdParam: String?
    ): PageResult<SpaceInvitationResp> {
        val spaceId = spaceIdParam?.let(::requireSpaceInternalId)
            ?: RequestContext.getSpaceId()
            ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "未指定空间ID，请提供 space_id 参数或设置 X-Space-Id 请求头")
        return (spaceInvitationService.listBySpaceId(spaceId)).toPageAll()
    }

    /**
     * 禁用邀请链接
     *
     * DELETE /admv1/invitations/{id}
     */
    @DeleteMapping("/{id}")
    @RequiresPermission(value = ["tenant:invitation:delete"])
    @Operation(summary = "禁用邀请链接", description = "禁用指定的邀请链接，使其不再可用")
    fun disableInvitation(@PathVariable id: String): SpaceInvitationResp {
        return spaceInvitationService.disableInvitation(id)
    }

    // ========== 请求数据类 ==========

    /**
     * 创建邀请请求
     */
    data class CreateInvitationRequest(
        /** 空间ID，不传则使用当前请求上下文中的空间ID */
        val spaceId: String? = null,
        /** 成员类型：staff / admin / external */
        val memberType: String? = null,
        /** 邀请邮箱（可选，指定后只有该邮箱可以使用此邀请码） */
        val email: String? = null,
        /** 最大使用次数（默认 1，0 表示不限） */
        val maxUses: Int? = null,
        /** 过期时间 */
        val expiresAt: OffsetDateTime? = null
    )
}
