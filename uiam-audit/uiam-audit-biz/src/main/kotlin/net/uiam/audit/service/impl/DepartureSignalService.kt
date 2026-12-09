package net.uiam.audit.service.impl

import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import net.uiam.audit.domain.entity.DepartureSignalEntity
import net.uiam.audit.domain.enums.MemberRiskLabelEnum
import net.uiam.audit.domain.req.CreateDepartureSignalReq
import net.uiam.audit.repository.DepartureSignalRepository
import net.uiam.audit.repository.RiskLabelRepository
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.repository.MembershipRepository
import java.time.OffsetDateTime

/**
 * 离职信号服务（employee-risk-profiling P16）。
 *
 * 离职监控的最小克制形态（对齐 Purview 离职模板，吸取深信服事件教训）：
 * 只以**显式登记的最后工作日**为开关——窗口内风险分加倍、挂 DEPARTING 标签；
 * 不做任何行为内容/意图类推断。撤销 = 软删信号 + 摘标签。
 *
 * 每成员一条信号（重复登记覆盖），管理端 PUT 语义。
 *
 * @author UIAM Team
 * @since 2026-09-11
 */
@Service
open class DepartureSignalService(
    private val departureSignalRepository: DepartureSignalRepository,
    private val membershipRepository: MembershipRepository,
    private val riskLabelRepository: RiskLabelRepository,
    private val riskProfileService: RiskProfileService
) {

    /**
     * 登记/覆盖离职信号，并同步 DEPARTING 标签与画像乘数。
     */
    @Transactional
    open fun upsert(memberUuid: String, req: CreateDepartureSignalReq): DepartureSignalEntity {
        val tenantId = RequestContext.requireTenantId()
        val membership = membershipRepository.findMembershipByUuid(memberUuid)
            ?.takeIf { it.tenantId == tenantId }
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "成员不存在")
        val membershipId = membership.id
            ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的成员")
        val lastWorkingDate = req.lastWorkingDate
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "最后工作日不能为空")
        val source = if (req.source == SOURCE_HR_CONNECTOR) SOURCE_HR_CONNECTOR else SOURCE_MANUAL

        val entity = departureSignalRepository.upsert(
            DepartureSignalEntity(
                tenantId = tenantId,
                spaceId = membership.spaceId ?: 0L,
                membershipId = membershipId,
                lastWorkingDate = lastWorkingDate,
                source = source,
                note = req.note
            )
        )
        syncDepartingLabel(tenantId, membership.spaceId ?: 0L, membershipId, membership.username, lastWorkingDate)
        riskProfileService.refreshDepartureWeight(tenantId, membershipId)
        return entity
    }

    /** 撤销离职监控（软删信号 + 摘 DEPARTING 标签 + 分数去掉乘数）。 */
    @Transactional
    open fun remove(memberUuid: String) {
        val tenantId = RequestContext.requireTenantId()
        val membership = membershipRepository.findMembershipByUuid(memberUuid)
            ?.takeIf { it.tenantId == tenantId }
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "成员不存在")
        val membershipId = membership.id
            ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的成员")
        departureSignalRepository.softDeleteByTenantAndMembership(tenantId, membershipId)
        riskLabelRepository.deactivate(tenantId, membershipId, MemberRiskLabelEnum.DEPARTING.code)
        riskProfileService.refreshDepartureWeight(tenantId, membershipId)
    }

    open fun findByMemberUuid(memberUuid: String): DepartureSignalEntity? {
        val tenantId = RequestContext.requireTenantId()
        val membership = membershipRepository.findMembershipByUuid(memberUuid)
            ?.takeIf { it.tenantId == tenantId }
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "成员不存在")
        val membershipId = membership.id ?: return null
        return departureSignalRepository.findByTenantAndMembership(tenantId, membershipId)
    }

    private fun syncDepartingLabel(
        tenantId: Long,
        spaceId: Long,
        membershipId: Long,
        username: String?,
        lastWorkingDate: java.time.LocalDate
    ) {
        val expiresAt = lastWorkingDate.plusDays(RiskProfileService.DEPARTURE_GRACE_DAYS)
            .atTime(23, 59, 59).atOffset(OffsetDateTime.now().offset)
        val inWindow = !OffsetDateTime.now().isAfter(expiresAt)
        if (inWindow) {
            riskLabelRepository.upsertActive(
                net.uiam.audit.domain.entity.RiskLabelEntity(
                    tenantId = tenantId, spaceId = spaceId, membershipId = membershipId,
                    username = username,
                    labelCode = MemberRiskLabelEnum.DEPARTING.code,
                    source = RiskProfileService.SOURCE_RULE,
                    reason = "离职监控窗口内（最后工作日 $lastWorkingDate）",
                    evidence = null,
                    active = true,
                    expiresAt = expiresAt
                )
            )
        } else {
            riskLabelRepository.deactivate(tenantId, membershipId, MemberRiskLabelEnum.DEPARTING.code)
        }
    }

    companion object {
        const val SOURCE_MANUAL = "MANUAL"
        const val SOURCE_HR_CONNECTOR = "HR_CONNECTOR"
    }
}
