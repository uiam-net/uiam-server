package net.uiam.dept.service

import org.slf4j.LoggerFactory
import org.springframework.stereotype.Service
import net.uiam.dept.repository.OrgMembershipRelationRepository
import net.uiam.dept.repository.OrganizationRepository

/**
 * 组织数据范围解析器实现（authz 数据权限 DEPT 档位）
 *
 * @author UIAM Team
 * @since 2026-11-01
 */
@Service
open class OrgDataScopeResolver(
    private val organizationRepository: OrganizationRepository,
    private val relationRepository: OrgMembershipRelationRepository
) : IOrgDataScopeResolver {

    private val logger = LoggerFactory.getLogger(OrgDataScopeResolver::class.java)

    override fun findPrimaryOrgUuid(membershipId: Long, spaceId: Long?): String? {
        val relations = if (spaceId != null) {
            relationRepository.listRelationsByMembership(membershipId, spaceId)
        } else {
            relationRepository.listRelationsByMembershipCrossSpace(membershipId)
        }.filter { it.orgId != null }
        if (relations.isEmpty()) {
            return null
        }
        val primaryOrgId = (relations.firstOrNull { it.isPrimary } ?: relations.first()).orgId!!
        return organizationRepository.findOrganizationById(primaryOrgId)?.uuid
    }

    override fun expandSubtreeUuids(orgUuid: String): Set<String> {
        val org = organizationRepository.findOrganizationByUuid(orgUuid)
        val path = org?.path
        if (org == null || path.isNullOrBlank()) {
            if (org == null) {
                logger.warn("展开组织子树失败：组织不存在: orgUuid={}", orgUuid)
            }
            return emptySet()
        }
        val selfUuid = org.uuid
        if (selfUuid == null) {
            logger.warn("展开组织子树失败：组织 uuid 缺失: orgId={}", org.id)
            return emptySet()
        }
        val uuids = mutableSetOf(selfUuid)
        uuids += organizationRepository.listDescendants(path, org.id ?: 0L)
            .mapNotNull { it.uuid }
        return uuids
    }
}
