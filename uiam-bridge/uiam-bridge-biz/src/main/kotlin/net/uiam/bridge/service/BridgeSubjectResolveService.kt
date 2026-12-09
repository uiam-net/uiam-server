package net.uiam.bridge.service

import org.springframework.stereotype.Service
import net.uiam.bridge.domain.req.BridgeSubjectResolveReq
import net.uiam.bridge.domain.resp.BridgeSubjectResolveResp
import net.uiam.core.domain.entity.IdentitySourceBindingEntity
import net.uiam.core.domain.entity.IdentitySourceEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.enums.bridge.BridgeEntityType
import net.uiam.core.exception.throwError
import net.uiam.core.repository.IdentitySourceBindingRepository
import net.uiam.core.repository.MembershipRepository
import net.uiam.dept.repository.OrgMembershipRelationRepository
import net.uiam.dept.service.IOrganizationService

/**
 * 主体反映射服务（POST /v1/bridge/sources/{uuid}/resolve-subject，Agent PDP 用）。
 *
 * 把 membership uuid 换算成 ERP 侧标识：`external_user_id` 来自该源的 USER 绑定，
 * `org_external_ids` 来自成员在源空间内组织的 ORG 绑定，`primary_org_external_id`
 * 取 `org_membership_relations.is_primary` 关系对应的外部 id。自然人成员无绑定 →
 * `404 external_mapping_not_found`；机器主体（SERVICE_ACCOUNT/AGENT）无绑定 →
 * `account_type = system`、`external_user_id = null`（允许自主调用）。
 *
 * @author UIAM Team
 */
@Service
open class BridgeSubjectResolveService(
    private val membershipRepository: MembershipRepository,
    private val bindingRepository: IdentitySourceBindingRepository,
    private val organizationService: IOrganizationService,
    private val orgMembershipRelationRepository: OrgMembershipRelationRepository,
) {

    /**
     * 解析成员的 ERP 侧标识与组织外部 id 集合。
     */
    open fun resolve(source: IdentitySourceEntity, req: BridgeSubjectResolveReq): BridgeSubjectResolveResp {
        val member = membershipRepository.findMembershipByUuid(req.membershipUuid)
        // 越租户/不存在的 membership 同响应（resource_not_found，不泄露存在性）
        if (member == null || member.tenantId != source.tenantId || member.id == null) {
            throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "成员不存在: ${req.membershipUuid}")
        }
        val sourceId = requireNotNull(source.id)
        val memberId = requireNotNull(member.id)

        val userBinding = bindingRepository.findByInternalIds(sourceId, BridgeEntityType.USER, listOf(memberId))[memberId]
        val machine = member.isMachineMember()
        // 自然人未绑定 ERP 外部 id → 404 external_mapping_not_found；机器主体允许无绑定自主调用
        if (userBinding == null && !machine) {
            throwError(ErrorCodeEnum.EXTERNAL_MAPPING_NOT_FOUND, "成员未绑定 ERP 外部标识: ${req.membershipUuid}")
        }

        val orgs = source.spaceId
            ?.let { organizationService.getOrganizationsByMembership(memberId, it) }
            ?: emptyList()
        val orgBindings: Map<Long, IdentitySourceBindingEntity> =
            bindingRepository.findByInternalIds(sourceId, BridgeEntityType.ORG, orgs.mapNotNull { it.internalId })
        val orgExternalIds = orgs.mapNotNull { org ->
            org.internalId?.let { internalId -> orgBindings[internalId]?.externalId }
        }.distinct()

        return BridgeSubjectResolveResp(
            membershipUuid = member.uuid ?: req.membershipUuid,
            username = member.username ?: "",
            externalUserId = userBinding?.externalId,
            accountType = if (machine) ACCOUNT_TYPE_SYSTEM else ACCOUNT_TYPE_HUMAN,
            primaryOrgExternalId = primaryOrgExternalId(memberId, source.spaceId, orgBindings),
            orgExternalIds = orgExternalIds,
            memberStatus = if (member.isActive()) MEMBER_STATUS_ACTIVE else MEMBER_STATUS_DISABLED,
            cacheTtlSeconds = CACHE_TTL_SECONDS,
        )
    }

    /** 主组织（is_primary 关系）的 ERP 外部 id；无主组织或主组织未绑定 → null。 */
    private fun primaryOrgExternalId(
        memberId: Long,
        spaceId: Long?,
        orgBindings: Map<Long, IdentitySourceBindingEntity>,
    ): String? {
        if (spaceId == null) return null
        val primaryOrgId = orgMembershipRelationRepository
            .listRelationsByMembership(memberId, spaceId)
            .firstOrNull { it.isPrimary }
            ?.orgId
            ?: return null
        return orgBindings[primaryOrgId]?.externalId
    }

    private companion object {
        const val ACCOUNT_TYPE_HUMAN = "human"
        const val ACCOUNT_TYPE_SYSTEM = "system"
        const val MEMBER_STATUS_ACTIVE = "active"
        const val MEMBER_STATUS_DISABLED = "disabled"
        const val CACHE_TTL_SECONDS = 60
    }
}
