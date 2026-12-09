package net.uiam.bridge.sync

import org.slf4j.LoggerFactory
import org.springframework.stereotype.Service
import net.uiam.core.domain.entity.IdentitySourceBindingEntity
import net.uiam.core.domain.entity.IdentitySourceEntity
import net.uiam.core.domain.enums.bridge.BridgeEntityType
import net.uiam.core.repository.IdentitySourceBindingRepository
import net.uiam.core.repository.MembershipRepository
import net.uiam.dept.domain.req.UpdateOrgReq
import net.uiam.dept.service.IOrganizationService

/**
 * 组织待回填引用修复（legacy ERP sidecar bridge 两阶段解析的第二阶段）
 *
 * ORG/USER 批次末尾运行：重读该源所有带 pending 引用的 org 绑定，逐条解析——
 * - pending 父组织：父绑定就绪后与现父不同则 `moveTo(parentInternalId, orgInternalId)`；
 * - pending 主管：user 绑定就绪后把 membership uuid 经 `update` 回填 leader；
 * 解析成功的 pending 列清空。
 *
 * 每条绑定一个独立事务（[BridgeSyncRunner.inSyncTransaction]）；单条失败只记日志
 * （只带 external id，不整批失败、不计入批次 counts——counts 只描述条目结果）。
 *
 * @author UIAM Team
 */
@Service
open class OrgRefRepair(
    private val bindingRepository: IdentitySourceBindingRepository,
    private val organizationService: IOrganizationService,
    private val membershipRepository: MembershipRepository,
    private val runner: BridgeSyncRunner,
) {

    private val log = LoggerFactory.getLogger(javaClass)

    /** 消费该源全部带 pending 引用的 org 绑定；单条失败不影响其余。 */
    open fun repair(source: IdentitySourceEntity) {
        val sourceId = source.id ?: return
        bindingRepository.listWithPendingRefs(sourceId, BridgeEntityType.ORG).forEach { binding ->
            try {
                runner.inSyncTransaction(source) { resolvePending(sourceId, binding) }
            } catch (ex: tech.zhenbei.unilibs.rest.problem.ProblemException) {
                log.warn("组织待回填引用修复失败: sourceUuid={}, externalId={}, code={}", source.uuid, binding.externalId, ex.code)
            } catch (ex: Exception) {
                log.warn("组织待回填引用修复失败: sourceUuid={}, externalId={}, reason={}", source.uuid, binding.externalId, ex.javaClass.simpleName)
            }
        }
    }

    private fun resolvePending(sourceId: Long, binding: IdentitySourceBindingEntity) {
        val orgInternalId = binding.internalId ?: return
        val bindingId = binding.id ?: return
        var pendingParent = binding.pendingParentExternalId
        var pendingLeader = binding.pendingLeaderExternalId
        var changed = false

        if (pendingParent != null) {
            val parentInternalId = bindingRepository.findByExternalId(sourceId, BridgeEntityType.ORG, pendingParent)?.internalId
            if (parentInternalId != null) {
                val org = organizationService.getById(orgInternalId)
                if (org != null && org.internalParentId != parentInternalId) {
                    organizationService.moveTo(parentInternalId, orgInternalId)
                }
                pendingParent = null
                changed = true
            }
        }

        if (pendingLeader != null) {
            val membershipId = bindingRepository.findByExternalId(sourceId, BridgeEntityType.USER, pendingLeader)?.internalId
            val leaderUuid = membershipId?.let { membershipRepository.findMembershipUuidById(it) }
            if (leaderUuid != null) {
                organizationService.getById(orgInternalId)?.let { org ->
                    organizationService.update(
                        orgInternalId,
                        UpdateOrgReq(
                            name = org.name,
                            description = null,
                            leaderId = leaderUuid,
                            quotaMaxUsers = null,
                            quotaMaxDepts = null,
                            sortOrder = org.sortOrder,
                            status = org.status,
                        ),
                    )
                }
                pendingLeader = null
                changed = true
            }
        }

        if (changed) {
            bindingRepository.setPendingRefs(bindingId, pendingParent, pendingLeader)
        }
    }
}
