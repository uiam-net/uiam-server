package net.uiam.agent.decision

import org.jooq.DSLContext
import org.springframework.stereotype.Repository
import net.uiam.core.repository.andTenantIdIfScoped
import net.uiam.db.tables.OrgMembershipRelations
import net.uiam.db.tables.OrgOrganizations

/**
 * 部门负责人解析器（legacy ERP sidecar bridge Task 9）。
 *
 * 为委托请求的 HITL 审批路由提供「代表成员的部门 leader」：
 * 1. 取成员的主组织（`org_membership_relations.is_primary = true`，多主取最小 id；
 *    无主组织回退最小 id 的关系行）；
 * 2. 沿 `org_organizations.parent_id` 向上走访，读每级的 `leader_id`（成员关系内部 id）：
 *    - 命中非本人的 leader → 返回该 leader 的 membership 内部 id；
 *    - leader 缺失或 leader 是成员本人（禁止自批）→ 继续上溯 parent；
 * 3. visited 集合 + 深度帽 [MAX_DEPTH] 终止组织树成环；其余终止条件（无组织关系、
 *    根组织无可用 leader、组织行缺失）一律返回 null（fail-closed 回退调用方既有路由）。
 *
 * 返回值是 membership 内部 id，只作审批单的 expected_approver 落库，不出 wire
 * （UUID-only 契约不受影响）。jOOQ 直查 org_membership_relations / org_organizations
 * 两表，谓词经 [andTenantIdIfScoped] 自动补租户隔离，SQL 全便携
 * （MySQL + PostgreSQL 双库兼容）。
 *
 * @author UIAM Team
 * @since 2026-12-06
 */
@Repository
open class DeptLeaderResolver(
    private val dsl: DSLContext
) {

    companion object {
        /** 组织树上溯深度帽：超过即视为环/异常树，返回 null。 */
        private const val MAX_DEPTH = 32
    }

    private val rel = OrgMembershipRelations.ORG_MEMBERSHIP_RELATIONS
    private val org = OrgOrganizations.ORG_ORGANIZATIONS

    /** 组织节点投影（parent_id / leader_id 均可空）。 */
    private data class OrgNode(
        val parentId: Long?,
        val leaderId: Long?
    )

    /**
     * 解析成员的部门负责人 membership 内部 id；无组织关系或树上无可用 leader 返回 null。
     */
    open fun resolve(tenantId: Long, membershipId: Long): Long? {
        if (membershipId <= 0L) {
            return null
        }
        var currentOrgId = primaryOrgId(tenantId, membershipId) ?: return null
        val visited = HashSet<Long>()
        var depth = 0
        while (depth < MAX_DEPTH) {
            if (!visited.add(currentOrgId)) {
                return null // 组织树成环
            }
            depth++
            val node = findOrg(tenantId, currentOrgId) ?: return null
            val leaderId = node.leaderId
            if (leaderId != null && leaderId != membershipId) {
                return leaderId
            }
            // leader 缺失或就是成员本人 → 继续上溯父组织
            currentOrgId = node.parentId ?: return null
        }
        return null
    }

    /** 成员的主组织 id：is_primary 优先（多主取最小 id），无主回退最小 id 关系行。 */
    private fun primaryOrgId(tenantId: Long, membershipId: Long): Long? =
        dsl.select(rel.ORG_ID)
            .from(rel)
            .where(rel.TENANT_ID.eq(tenantId).andTenantIdIfScoped(rel))
            .and(rel.MEMBERSHIP_ID.eq(membershipId))
            .orderBy(rel.IS_PRIMARY.desc(), rel.ID.asc())
            .limit(1)
            .fetchOne(rel.ORG_ID)

    /** 按 id 读组织行（排除软删），返回 parent/leader 投影；不存在返回 null。 */
    private fun findOrg(tenantId: Long, orgId: Long): OrgNode? =
        dsl.select(org.PARENT_ID, org.LEADER_ID)
            .from(org)
            .where(org.ID.eq(orgId).andTenantIdIfScoped(org))
            .and(org.TENANT_ID.eq(tenantId))
            .and(org.DELETED_AT.isNull)
            .limit(1)
            .fetchOne { r -> OrgNode(parentId = r.get(org.PARENT_ID), leaderId = r.get(org.LEADER_ID)) }
}
