package net.uiam.agent.outbound.event

import org.slf4j.LoggerFactory
import org.springframework.stereotype.Component
import org.springframework.transaction.event.TransactionPhase
import org.springframework.transaction.event.TransactionalEventListener
import net.uiam.agent.outbound.repository.OutboundGrantRepository
import net.uiam.agent.outbound.service.OutboundTokenVaultService
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.event.MembershipUpdatedEvent
import net.uiam.core.repository.MembershipRepository

/**
 * 人类员工离职/禁用时级联撤销名下全部 Outbound Token Vault Grant 并异步吊销上游令牌（ADR-5）。
 */
@Component
class AgentOutboundGrantRevocationListener(
    private val membershipRepository: MembershipRepository,
    private val grantRepository: OutboundGrantRepository,
    private val vaultService: OutboundTokenVaultService
) {
    private val logger = LoggerFactory.getLogger(AgentOutboundGrantRevocationListener::class.java)

    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
    fun onMembershipDisabled(event: MembershipUpdatedEvent) {
        val statusTo = (event.changes["status"] as? Map<*, *>)?.get("to") as? Int
        if (statusTo != MembershipEntity.STATUS_DISABLED) {
            return
        }
        try {
            val membership = membershipRepository.findMembershipByIdUnscoped(event.membershipId) ?: return
            if (membership.status != MembershipEntity.STATUS_DISABLED) return
            val activeGrants = grantRepository.listActiveByMembershipUnscoped(event.membershipId)
            for (grant in activeGrants) {
                grantRepository.updateStatus(grant.tenantId!!, grant.id!!, "REVOKED")
                vaultService.revokeUpstreamAsync(grant)
            }
            if (activeGrants.isNotEmpty()) {
                logger.info(
                    "员工停用级联撤销出站 Grant: membershipId={}, count={}",
                    event.membershipId, activeGrants.size
                )
            }
        } catch (ex: Exception) {
            logger.warn("级联撤销出站 Grant 失败 membershipId={} err={}", event.membershipId, ex.message)
        }
    }
}
