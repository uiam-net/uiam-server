package net.uiam.authn.service

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.ArgumentMatchers.anyLong
import org.mockito.Mockito
import org.mockito.Mockito.`when`
import net.uiam.authn.domain.entity.AppAccessPolicyEntity
import net.uiam.authn.domain.enums.AppPolicyEffect
import net.uiam.authn.domain.enums.AppPolicySubjectType
import net.uiam.authn.repository.AppAccessPolicyRepository
import net.uiam.authn.service.impl.AppVisibilityServiceImpl
import net.uiam.authn.support.UserCurrentContext
import net.uiam.authz.domain.entity.RoleEntity
import net.uiam.authz.repository.SubjectRoleRepository
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.repository.MembershipRepository
import net.uiam.dept.repository.OrgMembershipRelationRepository
import net.uiam.dept.repository.UserGroupMemberRepository
import java.time.OffsetDateTime

/**
 * AppVisibilityService 完整可见性算法矩阵测试（spec 3.3）。
 *
 * 纯单元测试，mock 5 个仓储。使用原生 Mockito（无 mockito-kotlin，见 Task 1 结论）。
 * 覆盖 8 个用例：IDENTITY/MEMBERSHIP/ORG/ROLE 匹配、ALLOW+DENY=DENY 胜、过期忽略、
 * 无策略=不可见（白名单默认）、租户全局策略匹配。
 */
class AppVisibilityServiceTest {

    private lateinit var membershipRepo: MembershipRepository
    private lateinit var userGroupRepo: UserGroupMemberRepository
    private lateinit var orgRepo: OrgMembershipRelationRepository
    private lateinit var subjectRoleRepo: SubjectRoleRepository
    private lateinit var policyRepo: AppAccessPolicyRepository
    private lateinit var service: AppVisibilityServiceImpl

    private val ctx = UserCurrentContext(
        membershipId = 100L, identityId = 200L, tenantId = 10L, spaceId = 50L
    )

    @BeforeEach
    fun setup() {
        membershipRepo = Mockito.mock(MembershipRepository::class.java)
        userGroupRepo = Mockito.mock(UserGroupMemberRepository::class.java)
        orgRepo = Mockito.mock(OrgMembershipRelationRepository::class.java)
        subjectRoleRepo = Mockito.mock(SubjectRoleRepository::class.java)
        policyRepo = Mockito.mock(AppAccessPolicyRepository::class.java)
        service = AppVisibilityServiceImpl(
            membershipRepo, userGroupRepo, orgRepo, subjectRoleRepo, policyRepo
        )
        // 默认：当前用户在该租户下只有一个 membership（自身），identityId=200
        `when`(membershipRepo.findMembershipById(100L))
            .thenReturn(MembershipEntity(id = 100L, identityId = 200L, tenantId = 10L))
        `when`(membershipRepo.listMembershipsByIdentity(200L))
            .thenReturn(listOf(MembershipEntity(id = 100L, identityId = 200L, tenantId = 10L)))
        // 默认：无 group / org / role 命中（除非用例显式 stub）
        `when`(userGroupRepo.findGroupIdsByUserId(anyLong())).thenReturn(emptyList())
        `when`(orgRepo.findOrgIdsByMembership(anyLong(), anyLong())).thenReturn(emptyList())
        `when`(subjectRoleRepo.selectAllEffectiveRoles(anyLong())).thenReturn(emptyList())
    }

    @Test
    fun `IDENTITY policy match makes app visible`() {
        `when`(policyRepo.findByTenantAndSpace(10L, listOf(50L, null))).thenReturn(
            listOf(
                policy(appId = 1L, subjectType = AppPolicySubjectType.IDENTITY, subjectId = 200L)
            )
        )
        assertEquals(setOf(1L), service.listVisibleAppIds(ctx))
    }

    @Test
    fun `MEMBERSHIP policy match makes app visible`() {
        `when`(policyRepo.findByTenantAndSpace(10L, listOf(50L, null))).thenReturn(
            listOf(
                policy(appId = 1L, subjectType = AppPolicySubjectType.MEMBERSHIP, subjectId = 100L)
            )
        )
        assertEquals(setOf(1L), service.listVisibleAppIds(ctx))
    }

    @Test
    fun `ORG policy match when membership in org`() {
        `when`(orgRepo.findOrgIdsByMembership(100L, 50L)).thenReturn(listOf(5L))
        `when`(policyRepo.findByTenantAndSpace(10L, listOf(50L, null))).thenReturn(
            listOf(
                policy(appId = 1L, subjectType = AppPolicySubjectType.ORG, subjectId = 5L)
            )
        )
        assertEquals(setOf(1L), service.listVisibleAppIds(ctx))
    }

    @Test
    fun `ROLE policy match when user has role`() {
        `when`(subjectRoleRepo.selectAllEffectiveRoles(100L)).thenReturn(
            listOf(RoleEntity(id = 7L))
        )
        `when`(policyRepo.findByTenantAndSpace(10L, listOf(50L, null))).thenReturn(
            listOf(
                policy(appId = 1L, subjectType = AppPolicySubjectType.ROLE, subjectId = 7L)
            )
        )
        assertEquals(setOf(1L), service.listVisibleAppIds(ctx))
    }

    @Test
    fun `ALLOW and DENY both hit - DENY wins`() {
        `when`(policyRepo.findByTenantAndSpace(10L, listOf(50L, null))).thenReturn(
            listOf(
                policy(
                    appId = 1L, subjectType = AppPolicySubjectType.MEMBERSHIP, subjectId = 100L,
                    effect = AppPolicyEffect.ALLOW
                ),
                policy(
                    appId = 1L, subjectType = AppPolicySubjectType.IDENTITY, subjectId = 200L,
                    effect = AppPolicyEffect.DENY
                ),
            )
        )
        assertTrue(service.listVisibleAppIds(ctx).isEmpty())
    }

    @Test
    fun `expired policy is ignored`() {
        `when`(policyRepo.findByTenantAndSpace(10L, listOf(50L, null))).thenReturn(
            listOf(
                policy(
                    appId = 1L, subjectType = AppPolicySubjectType.MEMBERSHIP, subjectId = 100L,
                    expiresAt = OffsetDateTime.now().minusDays(1)
                )
            )
        )
        assertTrue(service.listVisibleAppIds(ctx).isEmpty())
    }

    @Test
    fun `no policy means not visible - whitelist default`() {
        `when`(policyRepo.findByTenantAndSpace(10L, listOf(50L, null))).thenReturn(emptyList())
        assertTrue(service.listVisibleAppIds(ctx).isEmpty())
    }

    @Test
    fun `only tenant-global policy (space_id null) matches`() {
        `when`(policyRepo.findByTenantAndSpace(10L, listOf(50L, null))).thenReturn(
            listOf(
                // spaceId=null → 租户全局策略
                policy(
                    appId = 1L, subjectType = AppPolicySubjectType.MEMBERSHIP, subjectId = 100L,
                    spaceId = null
                )
            )
        )
        assertEquals(setOf(1L), service.listVisibleAppIds(ctx))
    }

    private fun policy(
        appId: Long,
        subjectType: AppPolicySubjectType,
        subjectId: Long,
        effect: AppPolicyEffect = AppPolicyEffect.ALLOW,
        expiresAt: OffsetDateTime? = null,
        spaceId: Long? = null,
    ) = AppAccessPolicyEntity(
        tenantId = 10L, appId = appId, spaceId = spaceId,
        subjectType = subjectType, subjectId = subjectId,
        effect = effect, expiresAt = expiresAt,
    )
}
