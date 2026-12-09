package net.uiam.authn.service.impl

import org.springframework.stereotype.Service
import net.uiam.authn.domain.enums.AppPolicyEffect
import net.uiam.authn.domain.enums.AppPolicySubjectType
import net.uiam.authn.repository.AppAccessPolicyRepository
import net.uiam.authn.service.AppVisibilityService
import net.uiam.authn.support.UserCurrentContext
import net.uiam.authz.repository.SubjectRoleRepository
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.repository.MembershipRepository
import net.uiam.dept.repository.OrgMembershipRelationRepository
import net.uiam.dept.repository.UserGroupMemberRepository

/**
 * 应用可见性算法实现（spec 3.3）。
 *
 * 算法步骤：
 *  1. 通过 `identityId` 反查当前租户下所有 membership，得到 `membershipIds`。
 *  2. 解析主体 id 集合：`groupIds`（按 userId）、`orgIds`（按 membershipId + spaceId）、
 *     `roleIds`（按 membershipId）。
 *  3. 拉取策略：`findByTenantAndSpace(tenantId, [spaceId, null])`（当前空间 + 租户全局叠加）。
 *  4. 过滤过期策略；对每条策略按 (subjectType, subjectId) 匹配，命中则分别计入 ALLOW / DENY 桶。
 *  5. 返回 `allowed - denied`（DENY 优先）。
 *
 * GROUP 主体解析状态：[MembershipEntity] 当前**无 userId 字段**，故一期 GROUP 主体降级为
 * 永不命中（spec 3.1 允许）。`extractUserId` 返回 null，groupIds 恒为空。后续若 MembershipEntity
 * 增加 userId，仅需修改 [extractUserId] 一处即可恢复 GROUP 解析。
 */
@Service
class AppVisibilityServiceImpl(
    private val membershipRepository: MembershipRepository,
    private val userGroupMemberRepository: UserGroupMemberRepository,
    private val orgMembershipRepository: OrgMembershipRelationRepository,
    private val subjectRoleRepository: SubjectRoleRepository,
    private val appAccessPolicyRepository: AppAccessPolicyRepository,
) : AppVisibilityService {

    override fun listVisibleAppIds(ctx: UserCurrentContext): Set<Long> {
        // 1. 当前用户在该租户下的所有 membership
        val membershipIds: List<Long> = membershipRepository
            .listMembershipsByIdentity(ctx.identityId)
            .filter { it.tenantId == ctx.tenantId }
            .mapNotNull { it.id }

        // 2. 解析主体 id 集合
        // GROUP：需 userId。当前 MembershipEntity 无 userId 字段 → extractUserId 返回 null → groupIds 为空
        val userIdForGroup: Long? = membershipRepository.findMembershipById(ctx.membershipId)
            ?.let(::extractUserId)
        val groupIds: List<Long> = userIdForGroup
            ?.let { userGroupMemberRepository.findGroupIdsByUserId(it) }
            ?: emptyList()

        // ORG：每个 membership 在当前 space 下的 org 归属
        val orgIds: List<Long> = membershipIds
            .flatMap { orgMembershipRepository.findOrgIdsByMembership(it, ctx.spaceId) }
            .distinct()

        // ROLE：当前 membership（=token user_id）的有效角色
        val roleIds: List<Long> = subjectRoleRepository.selectAllEffectiveRoles(ctx.membershipId)
            .mapNotNull { it.id }

        // 3. 拉策略：当前空间 + 租户全局，过滤已过期
        val policies = appAccessPolicyRepository
            .findByTenantAndSpace(ctx.tenantId, listOf(ctx.spaceId, null))
            .filter { !it.isExpired() }

        // 4. 匹配，分 ALLOW / DENY 桶
        val allowed = mutableSetOf<Long>()
        val denied = mutableSetOf<Long>()
        for (p in policies) {
            val hit = matches(p.subjectType, p.subjectId, ctx, membershipIds, groupIds, orgIds, roleIds)
            if (!hit) continue
            val appId = p.appId ?: continue
            if (p.effect == AppPolicyEffect.DENY) {
                denied.add(appId)
            } else {
                allowed.add(appId)
            }
        }

        // 5. DENY 优先：allowed - denied
        return allowed - denied
    }

    /**
     * 判断单条策略是否命中当前用户的主体集合。
     *
     * when 表达式覆盖全部 5 个主体类型 + null（null 安全兜底 → 不命中）。
     */
    private fun matches(
        subjectType: AppPolicySubjectType?,
        subjectId: Long?,
        ctx: UserCurrentContext,
        membershipIds: List<Long>,
        groupIds: List<Long>,
        orgIds: List<Long>,
        roleIds: List<Long>,
    ): Boolean {
        val sid = subjectId ?: return false
        return when (subjectType) {
            AppPolicySubjectType.IDENTITY -> sid == ctx.identityId
            AppPolicySubjectType.MEMBERSHIP -> sid in membershipIds
            AppPolicySubjectType.GROUP -> sid in groupIds
            AppPolicySubjectType.ORG -> sid in orgIds
            AppPolicySubjectType.ROLE -> sid in roleIds
            null -> false
        }
    }

    /**
     * 从 membership 实体抽取用于 GROUP 解析的 userId。
     *
     * ⚠️ 当前 [MembershipEntity] 无 userId 字段，返回 null → GROUP 主体一期降级为永不命中。
     * 若实体后续增加 userId（或通过 identity 反查得到真实用户 id），改此处即可。
     */
    private fun extractUserId(m: MembershipEntity): Long? = null
}
