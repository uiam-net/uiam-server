package net.uiam.dept.service

import org.springframework.stereotype.Service
import net.uiam.core.service.org.IOrgMembershipLookup
import net.uiam.dept.repository.OrgMembershipRelationRepository
import net.uiam.dept.repository.OrganizationRepository

/**
 * 成员→组织批量查询实现（core-api 端口；数据权限行过滤的组织维度回填）
 *
 * @author UIAM Team
 * @since 2026-11-01
 */
@Service
open class OrgMembershipLookup(
    private val relationRepository: OrgMembershipRelationRepository,
    private val organizationRepository: OrganizationRepository
) : IOrgMembershipLookup {

    override fun findOrgUuidsByMemberships(membershipIds: List<Long>, spaceId: Long?): Map<Long, List<String>> {
        if (membershipIds.isEmpty()) {
            return emptyMap()
        }
        val relations = relationRepository.listRelationsByMembershipIds(membershipIds, spaceId)
        if (relations.isEmpty()) {
            return emptyMap()
        }
        val orgUuidsById = organizationRepository.findOrganizationUuidsByIds(
            relations.mapNotNull { it.orgId }.distinct()
        )
        return relations
            .groupBy { it.membershipId }
            .mapNotNull { (membershipId, rows) ->
                val uuids = rows.mapNotNull { it.orgId?.let { orgUuidsById[it] } }.distinct()
                if (uuids.isEmpty()) null else membershipId?.let { it to uuids }
            }
            .toMap()
    }
}
