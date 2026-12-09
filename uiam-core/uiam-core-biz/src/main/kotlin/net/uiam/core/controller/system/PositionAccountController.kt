package net.uiam.core.controller.system

import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.rest.pagination.toPageAll
import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.http.HttpStatus
import org.springframework.web.bind.annotation.*
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.core.controller.BaseController
import net.uiam.core.domain.req.PositionAccountCreateReq
import net.uiam.core.domain.req.PositionTransferReq
import net.uiam.core.domain.resp.AccountTransferResp
import net.uiam.core.domain.resp.MembershipResp
import net.uiam.core.repository.AccountTransferRepository
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.service.identity.IIdentityInternalService
import net.uiam.core.service.identity.IMembershipBaseService
import net.uiam.core.service.identity.IMembershipInternalService
import net.uiam.core.service.user.ISpaceService
import jakarta.validation.Valid

/**
 * 岗位账号管理 Controller
 *
 * @author UIAM Team
 * @since 2026-04-21
 */
@Tag(name = "岗位账号", description = "岗位账号创建、转移管理")
@RestController
@RequestMapping("/sysv1/spaces/{spaceId}/position-accounts")
class PositionAccountController(
    private val membershipInternalService: IMembershipInternalService,
    private val membershipBaseService: IMembershipBaseService,
    private val accountTransferRepository: AccountTransferRepository,
    private val identityInternalService: IIdentityInternalService,
    private val spaceService: ISpaceService
) : BaseController() {

    private val logger = org.slf4j.LoggerFactory.getLogger(PositionAccountController::class.java)

    private fun requireSpaceInternalId(spaceId: String): Long {
        return spaceService.getByUuid(spaceId)?.internalId
            ?: throw NoSuchElementException("空间不存在: $spaceId")
    }

    private fun requireMembershipInSpace(spaceId: String, membershipId: String): MembershipResp {
        val internalSpaceId = requireSpaceInternalId(spaceId)
        // 「查不到」与下方跨空间守卫同码同形（防枚举）
        val membership = membershipBaseService.getByUuid(membershipId)
            ?: throwError(ErrorCodeEnum.MEMBERSHIP_NOT_FOUND, "岗位账号不存在")

        if (membership.internalSpaceId != internalSpaceId) {
            // 中性文案与「查不到」同码同形，不泄露跨空间存在性；细节记 warn 日志
            logger.warn("岗位账号不属于该空间: membershipId={}, spaceId={}", membershipId, spaceId)
            throwError(ErrorCodeEnum.MEMBERSHIP_NOT_FOUND, "岗位账号不存在")
        }

        return membership
    }

    private fun requireIdentityInternalId(identityUuid: String): Long {
        return identityInternalService.getEntityByUuid(identityUuid)?.id
            ?: throw NoSuchElementException("Identity 不存在: $identityUuid")
    }

    @Operation(summary = "创建岗位账号")
    @ResponseStatus(HttpStatus.CREATED)
    @PostMapping
    @RequiresPermission(value = ["system:position_account:create"])
    fun createPositionAccount(
        @PathVariable("spaceId") spaceId: String,
        @Valid @RequestBody request: PositionAccountCreateReq
    ): MembershipResp {
        val tenantId = requireCurrentTenantId().toLong()
        val entity = membershipInternalService.createPositionAccount(
            tenantId = tenantId,
            spaceId = requireSpaceInternalId(spaceId),
            username = request.username,
            positionName = request.positionName,
            positionCode = request.positionCode,
            displayName = request.displayName,
            identityId = requireIdentityInternalId(request.identityId)
        )
        return membershipBaseService.getById(entity.id!!)
            ?: throw IllegalStateException("刚创建的 Membership 查不到")
    }

    @Operation(summary = "转移岗位账号持有人")
    @PostMapping("/{membershipId}/transfer")
    @RequiresPermission(value = ["system:position_account:transfer"])
    fun transferPositionAccount(
        @PathVariable("spaceId") spaceId: String,
        @PathVariable("membershipId") membershipId: String,
        @Valid @RequestBody request: PositionTransferReq
    ) {
        val membership = requireMembershipInSpace(spaceId, membershipId)
        val operatedBy = getCurrentUserId()?.toLongOrNull()
        val internalMembershipId = membership.internalId
            ?: throw IllegalStateException("岗位账号内部ID缺失: $membershipId")
        membershipInternalService.transferPositionAccount(
            membershipId = internalMembershipId,
            toIdentityId = requireIdentityInternalId(request.toIdentityId),
            transferReason = request.transferReason,
            operatedBy = operatedBy
        )
    }

    @Operation(summary = "查看岗位账号转移历史")
    @GetMapping("/{membershipId}/transfer-history")
    fun getTransferHistory(
        @PathVariable("spaceId") spaceId: String,
        @PathVariable("membershipId") membershipId: String
    ): PageResult<AccountTransferResp> {
        val membership = requireMembershipInSpace(spaceId, membershipId)
        val internalMembershipId = membership.internalId
            ?: throw IllegalStateException("岗位账号内部ID缺失: $membershipId")
        val transfers = accountTransferRepository.listAccountTransfersByMembershipId(internalMembershipId)
        return (transfers.map { transfer ->
            val fromIdentity = identityInternalService.getEntityById(transfer.fromIdentityId!!)
            val toIdentity = identityInternalService.getEntityById(transfer.toIdentityId!!)
            AccountTransferResp(
                id = transfer.uuid ?: throw IllegalStateException("转移记录 UUID 为空: ${transfer.id ?: "unknown"}"),
                internalId = transfer.id,
                membershipId = membership.id,
                internalMembershipId = transfer.membershipId,
                fromIdentityId = fromIdentity?.uuid,
                internalFromIdentityId = transfer.fromIdentityId,
                toIdentityId = toIdentity?.uuid,
                internalToIdentityId = transfer.toIdentityId,
                fromIdentityName = fromIdentity?.name,
                toIdentityName = toIdentity?.name,
                transferReason = transfer.transferReason,
                operatedBy = transfer.operatedBy?.let { membershipBaseService.getById(it)?.id },
                internalOperatedBy = transfer.operatedBy,
                createdAt = transfer.createdAt
            )
        }).toPageAll()
    }
}
