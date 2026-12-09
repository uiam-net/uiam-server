package net.uiam.agent.toolprovider

import org.jooq.DSLContext
import org.jooq.Condition
import org.springframework.stereotype.Component
import net.uiam.agent.toolprovider.domain.resp.OrgMembersResolveResp
import net.uiam.core.repository.andTenantIdIfScoped
import net.uiam.db.tables.IdentityIdentities.IDENTITY_IDENTITIES
import net.uiam.db.tables.IdentityMemberships.IDENTITY_MEMBERSHIPS
import net.uiam.db.tables.OrgMembershipRelations.ORG_MEMBERSHIP_RELATIONS
import net.uiam.db.tables.OrgOrganizations.ORG_ORGANIZATIONS

/**
 * 组织 → 活跃成员解析 jOOQ 直查（UTIS v1 Task 7，
 * `POST /v1/tool-providers/org-members/resolve`，数据范围展开用）。
 *
 * 四步管道（全部可移植 DSL，无方言函数；租户隔离靠**显式** `tenant_id` 谓词——
 * 运行面调用方为 PEP M2M 凭证，无 RequestContext 租户上下文，
 * [andTenantIdIfScoped] 仅作管理面语境下的第二道防线）：
 *
 * 1. `org_organizations`：org uuid → 内部 id（**租户谓词钉在本步**——跨租户/未知
 *    org uuid 在此落空即短路返回空并集，绝不触碰后续成员表，杜绝跨租户探测）；
 * 2. `org_membership_relations`：org id 集合 → membership id 集合（该表无
 *    `deleted_at`/`status` 列，见其迁移定义）；
 * 3. `identity_memberships`：`status=1（活跃）AND deleted_at IS NULL` 且租户匹配
 *    （该列经 `:uiam-jooq` 生成为 INTEGER，取值 `eq(1)`，照 `MembershipRepository`
 *    对本表的既有惯例）；
 * 4. `identity_identities`：identity id → uuid。该表是全局人员表
 *    （`TenantScopedTables` TENANT_NULLABLE_EXCEPTION，`tenant_id` 恒 0），
 *    **不携带租户谓词**，仅 `deleted_at IS NULL`。
 *
 * 组装逻辑拆为纯函数（[normalizeOrgUuids] / [assembleMembers]）供
 * [OrgMemberResolveQueryTest] 直测；SQL 执行语句用 MockConnection 捕获断言谓词
 * 形状，行数据流正确性由 Task 14 双库实机验证兜底。
 *
 * @author UIAM Team
 */
@Component
open class OrgMemberResolveQuery(private val dsl: DSLContext) {

    /** 成员行投影（第 3/4 步装配输入；`identityUuid` 经 identities 反查填充）。 */
    data class MemberRow(
        val membershipId: Long,
        val membershipUuid: String?,
        val identityId: Long?,
        val identityUuid: String?,
    )

    /**
     * 解析并集。入参 [orgUuids] 应已由服务层规范化（trim/去空白/去重、数量 1..200）；
     * 未知/跨租户 org uuid 静默跳过（不报错，返回并集可能为空）。
     */
    open fun resolve(tenantId: Long, orgUuids: List<String>): OrgMembersResolveResp {
        val uuids = normalizeOrgUuids(orgUuids)
        if (uuids.isEmpty()) return OrgMembersResolveResp(emptyList(), emptyList())

        // 1. org uuid → 内部 id（租户内；未命中 = 未知/跨租户，静默空并集）
        val o = ORG_ORGANIZATIONS
        val orgIds = dsl.select(o.ID)
            .from(o)
            .where(orgUuidCondition(tenantId, uuids))
            .fetch(o.ID)
            .filterNotNull()
        if (orgIds.isEmpty()) return OrgMembersResolveResp(emptyList(), emptyList())

        // 2. org id 集合 → membership id 集合
        val r = ORG_MEMBERSHIP_RELATIONS
        val membershipIds = dsl.select(r.MEMBERSHIP_ID)
            .from(r)
            .where(relationCondition(tenantId, orgIds))
            .fetch(r.MEMBERSHIP_ID)
            .filterNotNull()
            .toSet()
        if (membershipIds.isEmpty()) return OrgMembersResolveResp(emptyList(), emptyList())

        // 3. 活跃成员（status=1 AND deleted_at IS NULL，租户匹配）
        val m = IDENTITY_MEMBERSHIPS
        val rows = dsl.select(m.ID, m.UUID, m.IDENTITY_ID)
            .from(m)
            .where(activeMembershipCondition(tenantId, membershipIds))
            .fetch { record -> Triple(record.get(m.ID), record.get(m.UUID), record.get(m.IDENTITY_ID)) }

        // 4. identity id → uuid（全局人员表，无租户谓词；服务账号无自然人则跳过）
        val identityIds = rows.mapNotNull { it.third }.toSet()
        val identityUuidsById: Map<Long, String?> = if (identityIds.isEmpty()) {
            emptyMap()
        } else {
            val i = IDENTITY_IDENTITIES
            dsl.select(i.ID, i.UUID)
                .from(i)
                .where(identityUuidCondition(identityIds))
                .fetch { record -> record.get(i.ID) to record.get(i.UUID) }
                .toMap()
        }

        return assembleMembers(
            rows.map { (membershipId, membershipUuid, identityId) ->
                MemberRow(membershipId, membershipUuid, identityId, identityId?.let { identityUuidsById[it] })
            },
        )
    }

    companion object {
        /** `org_uuids` 单次上限（spec：入参单次上限 200）。 */
        const val MAX_ORG_UUIDS = 200

        /** uuid 规范化：trim、去空白、去重、保序。 */
        fun normalizeOrgUuids(orgUuids: List<String>): List<String> =
            orgUuids.mapNotNull { it.trim().takeIf(String::isNotEmpty) }.distinct()

        /** 纯组装：两组 uuid 去重并集（保首次出现序；服务账号只出 membership uuid）。 */
        fun assembleMembers(rows: List<MemberRow>): OrgMembersResolveResp = OrgMembersResolveResp(
            identityUuids = rows.mapNotNull { it.identityUuid }.distinct(),
            membershipUuids = rows.mapNotNull { it.membershipUuid }.distinct(),
        )

        // ---- SQL 条件构造（纯 Condition，可离线渲染断言；执行在 [resolve] 管道） ----

        /** 第 1 步：org uuid → id（租户谓词强制——跨租户探测的隔离闸门）。 */
        private fun orgUuidCondition(tenantId: Long, uuids: Collection<String>): Condition {
            val o = ORG_ORGANIZATIONS
            return o.TENANT_ID.eq(tenantId)
                .and(o.UUID.`in`(uuids))
                .and(o.DELETED_AT.isNull)
                .andTenantIdIfScoped(o)
        }

        /** 第 2 步：org id 集合 → membership id（`org_membership_relations` 无 deleted_at 列）。 */
        private fun relationCondition(tenantId: Long, orgIds: Collection<Long>): Condition {
            val r = ORG_MEMBERSHIP_RELATIONS
            return r.TENANT_ID.eq(tenantId)
                .and(r.ORG_ID.`in`(orgIds))
                .andTenantIdIfScoped(r)
        }

        /** 第 3 步：活跃成员（status=1 AND deleted_at IS NULL，租户匹配）。 */
        private fun activeMembershipCondition(tenantId: Long, membershipIds: Collection<Long>): Condition {
            val m = IDENTITY_MEMBERSHIPS
            return m.TENANT_ID.eq(tenantId)
                .and(m.ID.`in`(membershipIds))
                .and(m.STATUS.eq(1))
                .and(m.DELETED_AT.isNull)
                .andTenantIdIfScoped(m)
        }

        /** 第 4 步：identity id → uuid（全局表，无租户谓词；仅未软删）。 */
        private fun identityUuidCondition(identityIds: Collection<Long>): Condition {
            val i = IDENTITY_IDENTITIES
            return i.ID.`in`(identityIds)
                .and(i.DELETED_AT.isNull)
        }
    }
}
