package net.uiam.authz.service.impl

import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import net.uiam.authz.domain.enums.AccessRequestStatusEnum
import net.uiam.authz.domain.resp.AccessRequestResp
import net.uiam.authz.repository.AccessRequestRepository
import net.uiam.authz.repository.AccessRequestRepository.AccessRequestRow
import net.uiam.authz.search.AccessRequestRsqlFilterAdapter
import net.uiam.authz.service.IRoleService
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.service.identity.IMembershipBaseService
import tech.zhenbei.unilibs.rest.pagination.PageResult
import java.time.LocalDateTime

/**
 * 访问申请服务（access-request S7，单级审批 MVP）。
 *
 * 状态机：PENDING → APPROVED/REJECTED（审批人）/ CANCELLED（申请人）。
 * 批准与角色分配同事务（[approve]）：assignToUser 失败整体回滚，记录保持 PENDING。
 * 硬守卫：申请人 ≠ 审批人（自审批拒绝）；同人同角色防重（PENDING 存续期）。
 *
 * @author UIAM Team
 * @since 2026-09-13
 */
@Service
open class AccessRequestService(
    private val repository: AccessRequestRepository,
    private val roleService: IRoleService,
    private val membershipService: IMembershipBaseService,
) {

    companion object {
        const val MAX_JUSTIFICATION_LENGTH = 500
        const val MAX_DECISION_NOTE_LENGTH = 500
    }

    /** 用户面：给自己申请角色 */
    open fun create(
        tenantId: Long,
        requesterMembershipId: Long,
        roleUuid: String,
        justification: String,
    ): AccessRequestResp = create(
        tenantId = tenantId,
        requesterMembershipId = requesterMembershipId,
        roleUuid = roleUuid,
        justification = justification,
        targetSubjectType = "USER",
        targetMembershipUuid = null,
        durationMinutes = null,
    )

    /** 用户面/Agent 治理面：支持 JIT 限时提权（durationMinutes）与 AGENT 目标主体 */
    open fun create(
        tenantId: Long,
        requesterMembershipId: Long,
        roleUuid: String,
        justification: String,
        targetSubjectType: String,
        targetMembershipUuid: String?,
        durationMinutes: Long?,
    ): AccessRequestResp {
        val trimmed = justification.trim()
        throwError(
            should = trimmed.isEmpty(),
            errorCode = ErrorCodeEnum.VALIDATION_ERROR,
            "申请理由不能为空",
        )
        throwError(
            should = trimmed.length > MAX_JUSTIFICATION_LENGTH,
            errorCode = ErrorCodeEnum.VALIDATION_ERROR,
            "申请理由长度不能超过 %d",
            MAX_JUSTIFICATION_LENGTH,
        )
        val normalizedSubjectType = targetSubjectType.trim().uppercase().ifBlank { "USER" }
        throwError(
            should = normalizedSubjectType !in setOf("USER", "AGENT"),
            errorCode = ErrorCodeEnum.VALIDATION_ERROR,
            "target_subject_type 仅支持 USER 或 AGENT: %s",
            targetSubjectType,
        )
        if (durationMinutes != null) {
            throwError(
                should = durationMinutes <= 0 || durationMinutes > 43200L,
                errorCode = ErrorCodeEnum.VALIDATION_ERROR,
                "duration_minutes 必须在 1 到 43200 分钟之间",
            )
        }
        val role = roleService.getByUuid(roleUuid.trim())
            ?: throwError(ErrorCodeEnum.ROLE_NOT_FOUND, "角色不存在: $roleUuid")
        val roleId = role.internalId
            ?: throwError(ErrorCodeEnum.ROLE_NOT_FOUND, "角色内部标识缺失: $roleUuid")
        val requester = membershipService.getById(requesterMembershipId)
        val targetMember = targetMembershipUuid?.trim()?.takeIf { it.isNotEmpty() }?.let { uuid ->
            membershipService.getByUuid(uuid)
                ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "目标成员不存在: $uuid")
        }
        val targetId = targetMember?.internalId ?: requesterMembershipId
        val targetUuid = targetMember?.id ?: requester?.id.orEmpty()
        val now = LocalDateTime.now(java.time.ZoneOffset.UTC)
        val expiresAt = durationMinutes?.let { now.plusMinutes(it) }

        val pending = repository.findPendingDuplicate(tenantId, targetId, roleId)
        throwError(
            should = pending != null,
            errorCode = ErrorCodeEnum.VALIDATION_ERROR,
            "相同角色的申请正在审批中（%s），请等待裁定或先撤回",
            pending?.uuid ?: "",
        )
        val row = repository.insert(
            tenantId = tenantId,
            requesterMembershipId = requesterMembershipId,
            requesterMembershipUuid = requester?.id.orEmpty(),
            requesterUsername = requester?.username.orEmpty(),
            roleId = roleId,
            roleUuid = role.id.orEmpty(),
            roleCode = role.code.orEmpty(),
            justification = trimmed,
            now = now,
            targetSubjectType = normalizedSubjectType,
            targetMembershipId = targetId,
            targetMembershipUuid = targetUuid,
            expiresAt = expiresAt,
        )
        return row.toResp()
    }

    /** 用户面：自己的申请分页（q/filter/sort 为 统一查询标准参数） */
    open fun pageMine(
        tenantId: Long,
        requesterMembershipId: Long,
        q: String?,
        filter: String?,
        sort: String?,
        pageNum: Long,
        pageSize: Long,
    ): PageResult<AccessRequestResp> {
        val extra = listOfNotNull(
            AccessRequestRsqlFilterAdapter.parse(filter),
            AccessRequestRsqlFilterAdapter.keyword(q)
        ).reduceOrNull { acc, next -> acc.and(next) }
        val page = repository.pageByRequester(
            tenantId, requesterMembershipId, extra, AccessRequestRsqlFilterAdapter.sort(sort), pageNum, pageSize
        )
        return PageResult.of(page.data.map { it.toResp() }, page.pagination.total, pageNum, pageSize)
    }

    /** 管理面：租户申请分页（q/filter/sort 为 统一查询标准参数；legacy status 已在 controller 并入 filter） */
    open fun pageForTenant(
        tenantId: Long,
        q: String?,
        filter: String?,
        sort: String?,
        pageNum: Long,
        pageSize: Long,
    ): PageResult<AccessRequestResp> {
        val extra = listOfNotNull(
            AccessRequestRsqlFilterAdapter.parse(filter),
            AccessRequestRsqlFilterAdapter.keyword(q)
        ).reduceOrNull { acc, next -> acc.and(next) }
        val page = repository.pageByTenant(
            tenantId, extra, AccessRequestRsqlFilterAdapter.sort(sort), pageNum, pageSize
        )
        return PageResult.of(page.data.map { it.toResp() }, page.pagination.total, pageNum, pageSize)
    }

    /** 用户面：撤回自己的 PENDING 申请 */
    open fun cancel(tenantId: Long, requesterMembershipId: Long, uuid: String): AccessRequestResp {
        val row = repository.findByUuid(tenantId, uuid)
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "申请不存在: $uuid")
        throwError(
            should = row.requesterMembershipId != requesterMembershipId,
            errorCode = ErrorCodeEnum.VALIDATION_ERROR,
            "只能撤回本人发起的申请",
        )
        return transition(row, AccessRequestStatusEnum.CANCELLED, approverId = null, approverUsername = null, note = null)
    }

    /**
     * 管理面：批准（分配角色 + 置 APPROVED，同事务）。
     * [approverMembershipId] 不得等于申请人（自审批硬守卫）。
     */
    @Transactional
    open fun approve(
        tenantId: Long,
        approverMembershipId: Long,
        uuid: String,
        decisionNote: String?,
    ): AccessRequestResp {
        val row = loadPending(tenantId, uuid)
        val effectiveTargetId = row.targetMembershipId ?: row.requesterMembershipId
        throwError(
            should = row.requesterMembershipId == approverMembershipId || effectiveTargetId == approverMembershipId,
            errorCode = ErrorCodeEnum.VALIDATION_ERROR,
            "不能审批自己发起或指向自己的申请",
        )
        validateNote(decisionNote)
        // 确定性授权走既有通道（内含权限变更事件 + 缓存驱逐）；失败抛错整体回滚
        val expiresOffset = row.expiresAt?.atOffset(java.time.ZoneOffset.UTC)
        val isAgentTarget = row.targetSubjectType.equals("AGENT", ignoreCase = true)
        if (isAgentTarget) {
            if (expiresOffset != null) {
                roleService.assignToMachineWithExpiry(
                    machineId = effectiveTargetId,
                    roleId = row.roleId,
                    createdBy = approverMembershipId,
                    spaceId = null,
                    expiresAt = expiresOffset,
                )
            } else {
                roleService.assignToMachine(
                    machineId = effectiveTargetId,
                    roleId = row.roleId,
                    createdBy = approverMembershipId,
                    spaceId = null,
                )
            }
        } else if (expiresOffset != null) {
            roleService.assignToUserWithExpiry(
                userId = effectiveTargetId,
                roleId = row.roleId,
                createdBy = approverMembershipId,
                spaceId = null,
                expiresAt = expiresOffset,
            )
        } else {
            roleService.assignToUser(
                userId = effectiveTargetId,
                roleId = row.roleId,
                createdBy = approverMembershipId,
                spaceId = null,
            )
        }
        return transition(
            row, AccessRequestStatusEnum.APPROVED,
            approverId = approverMembershipId,
            approverUsername = membershipService.getById(approverMembershipId)?.username,
            note = decisionNote,
        )
    }

    /** 管理面：拒绝（仅置态，不触碰角色） */
    open fun reject(
        tenantId: Long,
        approverMembershipId: Long,
        uuid: String,
        decisionNote: String?,
    ): AccessRequestResp {
        val row = loadPending(tenantId, uuid)
        throwError(
            should = row.requesterMembershipId == approverMembershipId,
            errorCode = ErrorCodeEnum.VALIDATION_ERROR,
            "不能审批自己发起的申请",
        )
        validateNote(decisionNote)
        return transition(
            row, AccessRequestStatusEnum.REJECTED,
            approverId = approverMembershipId,
            approverUsername = membershipService.getById(approverMembershipId)?.username,
            note = decisionNote,
        )
    }

    private fun loadPending(tenantId: Long, uuid: String): AccessRequestRow {
        val row = repository.findByUuid(tenantId, uuid)
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "申请不存在: $uuid")
        throwError(
            should = row.status != AccessRequestStatusEnum.PENDING.code,
            errorCode = ErrorCodeEnum.VALIDATION_ERROR,
            "申请已裁定（%s），不能重复处理",
            row.status,
        )
        return row
    }

    private fun transition(
        row: AccessRequestRow,
        target: AccessRequestStatusEnum,
        approverId: Long?,
        approverUsername: String?,
        note: String?,
    ): AccessRequestResp =
        repository.updateDecision(row.id, target.code, approverId, approverUsername, note, LocalDateTime.now())
            ?.toResp()
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "申请状态已变化，请刷新后重试")

    private fun validateNote(decisionNote: String?) {
        throwError(
            should = decisionNote != null && decisionNote.length > MAX_DECISION_NOTE_LENGTH,
            errorCode = ErrorCodeEnum.VALIDATION_ERROR,
            "裁定说明长度不能超过 %d",
            MAX_DECISION_NOTE_LENGTH,
        )
    }

    /** 纯行→Resp（快照列自足，免列表 N+1 查询） */
    private fun AccessRequestRow.toResp() = AccessRequestResp(
        uuid = uuid,
        status = status,
        role = AccessRequestResp.RoleBrief(uuid = roleUuid, code = roleCode, name = null),
        requester = AccessRequestResp.MemberRef(uuid = requesterMembershipUuid, username = requesterUsername),
        justification = justification,
        approver = approverMembershipId?.let {
            AccessRequestResp.MemberRef(uuid = null, username = approverUsername)
        },
        decisionNote = decisionNote,
        decidedAt = decidedAt,
        createdAt = createdAt,
        targetSubjectType = targetSubjectType,
        targetMembershipUuid = targetMembershipUuid,
        expiresAt = expiresAt,
        revokedAt = revokedAt,
    )
}
