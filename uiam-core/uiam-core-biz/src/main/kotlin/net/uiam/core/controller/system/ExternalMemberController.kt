package net.uiam.core.controller.system

import net.uiam.core.domain.resp.BatchResultResp
import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import jakarta.validation.Valid
import org.springframework.http.HttpStatus
import org.springframework.web.bind.annotation.*
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.core.controller.BaseController
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.domain.req.ExternalMemberCreateReq
import net.uiam.core.domain.resp.MembershipResp
import net.uiam.core.service.identity.IMembershipBaseService
import net.uiam.core.service.identity.IMembershipInternalService
import net.uiam.core.service.user.ISpaceService

/**
 * 外包人员管理 Controller
 *
 * @author UIAM Team
 * @since 2026-04-21
 */
@Tag(name = "外包人员", description = "外包人员账号管理")
@RestController
@RequestMapping("/sysv1/spaces/{spaceId}/external-members")
class ExternalMemberController(
    private val membershipInternalService: IMembershipInternalService,
    private val membershipBaseService: IMembershipBaseService,
    private val spaceService: ISpaceService
) : BaseController() {

    private val logger = org.slf4j.LoggerFactory.getLogger(ExternalMemberController::class.java)

    private fun requireSpaceInternalId(spaceId: String): Long {
        return spaceService.getByUuid(spaceId)?.internalId
            ?: throw NoSuchElementException("空间不存在: $spaceId")
    }

    private fun requireMembershipInSpace(spaceId: String, membershipId: String): MembershipResp {
        val internalSpaceId = requireSpaceInternalId(spaceId)
        // 「查不到」与下方跨空间守卫同码同形（防枚举）
        val membership = membershipBaseService.getByUuid(membershipId)
            ?: throwError(ErrorCodeEnum.MEMBERSHIP_NOT_FOUND, "成员关系不存在")

        if (membership.internalSpaceId != internalSpaceId) {
            // 中性文案与「查不到」同码同形，不泄露跨空间存在性；细节记 warn 日志
            logger.warn("成员关系不属于该空间: membershipId={}, spaceId={}", membershipId, spaceId)
            throwError(ErrorCodeEnum.MEMBERSHIP_NOT_FOUND, "成员关系不存在")
        }

        return membership
    }

    @Operation(summary = "创建外包人员")
    @ResponseStatus(HttpStatus.CREATED)
    @PostMapping
    @RequiresPermission(value = ["system:external_member:create"])
    fun createExternalMember(
        @PathVariable("spaceId") spaceId: String,
        @Valid @RequestBody request: ExternalMemberCreateReq
    ): MembershipResp {
        val tenantId = requireCurrentTenantId().toLong()
        val entity = membershipInternalService.createExternalMember(
            tenantId = tenantId,
            spaceId = requireSpaceInternalId(spaceId),
            username = request.username,
            email = request.email,
            phone = request.phone,
            displayName = request.displayName,
            contractStart = request.contractStart,
            contractEnd = request.contractEnd
        )
        return membershipBaseService.getById(entity.id!!)
            ?: throw IllegalStateException("刚创建的 Membership 查不到")
    }

    @Operation(summary = "禁用外包人员", description = "停用型删除：返回 200 + 禁用后的对象")
    @DeleteMapping("/{membershipId}")
    @RequiresPermission(value = ["system:external_member:delete"])
    fun disableExternalMember(
        @PathVariable("spaceId") spaceId: String,
        @PathVariable("membershipId") membershipId: String
    ): MembershipResp {
        requireMembershipInSpace(spaceId, membershipId)
        membershipBaseService.updateByUuid(uuid = membershipId, status = 0)
        return membershipBaseService.getByUuid(membershipId)
            ?: throw NoSuchElementException("成员关系不存在: $membershipId")
    }

    /**
     * 批量更新外包人员（REST 标准 R3 §1.1 batch-update 形态）
     *
     * body 显式声明更新范围：{"filter": "expired", "operation": "disable"}
     */
    @Operation(summary = "批量禁用到期外包人员", description = "batch-update 形态：body {\"filter\": \"expired\", \"operation\": \"disable\"}")
    @PostMapping("/batch-update")
    @RequiresPermission(value = ["system:external_member:update"])
    fun batchDisableExpired(@RequestBody request: Map<String, String>): BatchResultResp {
        if (request["filter"] != "expired" || request["operation"] != "disable") {
            throwError(ErrorCodeEnum.INVALID_PARAMETER, "当前仅支持 {\"filter\": \"expired\", \"operation\": \"disable\"}")
        }
        val disabledIds = membershipInternalService.disableExpiredExternalMembers()
        val succeeded = disabledIds.mapNotNull { membershipBaseService.getById(it)?.id }
        return BatchResultResp.of(succeeded)
    }

    /**
     * 旧形态（弃用窗口）：POST .../batch-disable-expired 将在一个发布周期后移除（R3 §1.1 batch-update）
     */
    @Deprecated("改用 POST .../external-members/batch-update，本路径将在一个发布周期后移除")
    @Operation(summary = "批量禁用到期外包人员（旧路径，已弃用）")
    @PostMapping("/batch-disable-expired")
    @RequiresPermission(value = ["system:external_member:update"])
    fun batchDisableExpiredLegacy(): BatchResultResp {
        return batchDisableExpired(mapOf("filter" to "expired", "operation" to "disable"))
    }
}
