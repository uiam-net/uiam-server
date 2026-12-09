package net.uiam.bridge.sync

import org.springframework.stereotype.Service
import net.uiam.core.domain.entity.IdentitySourceEntity
import net.uiam.core.domain.enums.bridge.BridgeEntityType
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.repository.TenantRepository
import net.uiam.dept.domain.enums.OrganizationTypeEnum
import net.uiam.dept.domain.req.CreateOrgReq
import net.uiam.dept.domain.req.UpdateOrgReq
import net.uiam.dept.service.IOrganizationService

/**
 * 组织同步处理器（erp 部门树 → UIAM 组织）
 *
 * 条目形状：`{ external_id, parent_external_id?, code, name, leader_external_user_id?, sort_order?, status }`
 *
 * 两阶段解析：父组织/主管外部引用未同步时先落绑定 pending 列（父为根创建），
 * 由 [OrgRefRepair] 在批次末尾（ORG/USER 批次）统一回填（moveTo / leaderId 盖写）。
 *
 * @author UIAM Team
 */
@Service
open class OrgSyncHandler(
    private val bindingSupport: BridgeBindingSupport,
    private val organizationService: IOrganizationService,
    private val membershipRepository: MembershipRepository,
    private val tenantRepository: TenantRepository,
) : BridgeEntitySyncHandler {

    override val entityType: BridgeEntityType = BridgeEntityType.ORG

    override fun upsert(source: IdentitySourceEntity, item: Map<String, Any?>): BridgeUpsertOutcome {
        val externalId = bindingSupport.requiredText(item, KEY_EXTERNAL_ID)
        val code = bindingSupport.requiredText(item, KEY_CODE)
        val name = bindingSupport.requiredText(item, KEY_NAME)
        val parentExternalId = bindingSupport.text(item, KEY_PARENT_EXTERNAL_ID)
        val leaderExternalUserId = bindingSupport.text(item, KEY_LEADER_EXTERNAL_USER_ID)
        val sortOrder = bindingSupport.intOrNull(item, KEY_SORT_ORDER) ?: DEFAULT_SORT_ORDER
        val statusInt = bindingSupport.statusInt(item)
        val hash = bindingSupport.payloadHash(item)
        val tenantId = requireNotNull(source.tenantId)

        val lookup = bindingSupport.lookupBinding(source, BridgeEntityType.ORG, externalId, hash) {
            organizationService.getByCode(tenantId, code)?.internalId
        }
        lookup.outcome?.let { return it }

        // 父组织 / 主管引用解析（未解析 → pending 列，修复阶段回填）
        val parentBinding = parentExternalId?.let { bindingSupport.findByExternalId(source, BridgeEntityType.ORG, it) }
        val parentInternalId = parentBinding?.internalId
        val leaderUuid = leaderExternalUserId
            ?.let { bindingSupport.findByExternalId(source, BridgeEntityType.USER, it)?.internalId }
            ?.let { membershipRepository.findMembershipUuidById(it) }

        val binding = lookup.binding
        if (binding == null) {
            // 新建：父已解析则以父为挂点，未解析落 pending（先建为根）
            val parentUuid = parentInternalId?.let { parentId ->
                organizationService.getById(parentId)?.id
                    ?: throwError(ErrorCodeEnum.EXTERNAL_MAPPING_NOT_FOUND, "父组织不存在: $parentId")
            }
            val created = organizationService.create(
                CreateOrgReq(
                    tenantId = tenantUuid(tenantId),
                    parentId = parentUuid,
                    type = if (parentExternalId == null) OrganizationTypeEnum.COMPANY else OrganizationTypeEnum.DEPARTMENT,
                    code = code,
                    name = name,
                    description = null,
                    leaderId = leaderUuid,
                    sortOrder = sortOrder,
                ),
            )
            val internalId = created.internalId
                ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "组织内部ID缺失: $externalId")
            bindingSupport.insertBinding(
                source,
                BridgeEntityType.ORG,
                externalId,
                internalId,
                hash,
                pendingParentExternalId = parentExternalId?.takeIf { parentInternalId == null },
                pendingLeaderExternalId = leaderExternalUserId?.takeIf { leaderUuid == null },
            )
            return BridgeUpsertOutcome.CREATED
        }

        // 更新 / 接管：父变化先 moveTo，再盖写基础字段（leaderId 仅在已解析时传入）
        val internalId = binding.internalId
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "绑定内部ID缺失: $externalId")
        val existing = organizationService.getById(internalId)
            ?: throwError(ErrorCodeEnum.EXTERNAL_MAPPING_NOT_FOUND, "绑定的组织不存在: $externalId")
        if (parentInternalId != null && existing.internalParentId != parentInternalId) {
            organizationService.moveTo(parentInternalId, internalId)
        }
        organizationService.update(
            internalId,
            UpdateOrgReq(
                name = name,
                description = null,
                leaderId = leaderUuid,
                quotaMaxUsers = null,
                quotaMaxDepts = null,
                sortOrder = sortOrder,
                status = statusInt,
            ),
        )
        bindingSupport.setPendingRefsIfChanged(
            binding,
            pendingParent = parentExternalId?.takeIf { parentInternalId == null },
            pendingLeader = leaderExternalUserId?.takeIf { leaderUuid == null },
        )
        bindingSupport.markSynced(binding.id!!, hash)
        return BridgeUpsertOutcome.UPDATED
    }

    /** 租户 uuid（CreateOrgReq 契约为出网 uuid；查询失败按业务失败处理）。 */
    private fun tenantUuid(tenantId: Long): String = tenantRepository.findTenantById(tenantId)?.uuid
        ?: throwError(ErrorCodeEnum.TENANT_NOT_FOUND, "租户不存在: $tenantId")

    private companion object {
        const val KEY_EXTERNAL_ID = "external_id"
        const val KEY_PARENT_EXTERNAL_ID = "parent_external_id"
        const val KEY_CODE = "code"
        const val KEY_NAME = "name"
        const val KEY_LEADER_EXTERNAL_USER_ID = "leader_external_user_id"
        const val KEY_SORT_ORDER = "sort_order"
        const val DEFAULT_SORT_ORDER = 0
    }
}
