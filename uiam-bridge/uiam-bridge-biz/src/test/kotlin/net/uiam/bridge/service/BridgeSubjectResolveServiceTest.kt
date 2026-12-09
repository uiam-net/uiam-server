package net.uiam.bridge.service

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import org.mockito.kotlin.eq
import net.uiam.core.domain.entity.IdentitySourceEntity
import net.uiam.core.domain.entity.IdentitySourceBindingEntity
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.enums.bridge.BridgeEntityType
import net.uiam.core.repository.IdentitySourceBindingRepository
import net.uiam.core.repository.IdentitySourceRepository
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.repository.SpaceRepository
import net.uiam.core.repository.TenantRepository
import net.uiam.dept.domain.resp.OrganizationResp
import net.uiam.dept.repository.OrgMembershipRelationRepository
import net.uiam.dept.service.IOrganizationService
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * BridgeSubjectResolveService 单测（mockito-kotlin）：
 *
 * - 已绑定成员：external_user_id 来自源的 USER 绑定，org_external_ids 来自成员在源空间
 *   内组织的 ORG 绑定，primary_org_external_id 取 is_primary 关系对应的外部 id；
 * - 未绑定的自然人成员 → 404 external_mapping_not_found；
 * - 未绑定的机器主体（SERVICE_ACCOUNT/AGENT）→ account_type = system、external_user_id = null；
 * - 禁用成员 member_status = disabled；越租户 membership 查不到（resource_not_found）。
 *
 * @author UIAM Team
 */
class BridgeSubjectResolveServiceTest {

    private val membershipRepository = mock(MembershipRepository::class.java)
    private val bindingRepository = mock(IdentitySourceBindingRepository::class.java)
    private val organizationService = mock(IOrganizationService::class.java)
    private val orgMembershipRelationRepository = mock(OrgMembershipRelationRepository::class.java)

    private val service = BridgeSubjectResolveService(
        membershipRepository,
        bindingRepository,
        organizationService,
        orgMembershipRelationRepository,
    )

    private fun source(id: Long = 1L, tenantId: Long = 1L, spaceId: Long? = 9L) = IdentitySourceEntity(
        id = id,
        uuid = "01980000-0000-7000-8000-00000000aa01",
        tenantId = tenantId,
        name = "老 ERP",
        code = "legacy-erp",
        type = IdentitySourceRepository.SOURCE_TYPE_SIDECAR,
        status = 1,
        spaceId = spaceId,
        sidecarApplicationId = 77L,
    )

    private fun member(
        id: Long = 21L,
        tenantId: Long = 1L,
        memberType: String = MembershipEntity.MEMBER_TYPE_STANDARD,
        status: Int? = MembershipEntity.STATUS_ACTIVE,
    ) = MembershipEntity(
        id = id,
        uuid = "m-uuid-1",
        tenantId = tenantId,
        username = "alice",
        memberType = memberType,
        status = status,
    )

    private fun userBinding(externalId: String) = IdentitySourceBindingEntity(
        id = 1001L,
        sourceId = 1L,
        entityType = BridgeEntityType.USER,
        externalId = externalId,
        internalId = 21L,
    )

    private fun orgBinding(externalId: String, internalId: Long) = IdentitySourceBindingEntity(
        id = internalId * 10,
        sourceId = 1L,
        entityType = BridgeEntityType.ORG,
        externalId = externalId,
        internalId = internalId,
    )

    /** OrganizationResp 构造器全字段兜底（仅测试关心的字段非空） */
    private fun organization(internalId: Long) = OrganizationResp(
        id = "org-$internalId", tenantId = "t", parentId = null, type = null, code = "org-$internalId", name = "org-$internalId",
        description = null, leaderId = null, parentPath = null, treePath = null, path = null,
        level = null, sortOrder = null, status = null, quotaMaxUsers = null, quotaMaxDepts = null,
        createdAt = null, updatedAt = null, internalId = internalId,
    )

    @Test
    fun `bound member resolves external id and org external ids`() {
        `when`(membershipRepository.findMembershipByUuid("m-uuid-1")).thenReturn(member())
        `when`(
            bindingRepository.findByInternalIds(1L, BridgeEntityType.USER, listOf(21L))
        ).thenReturn(mapOf(21L to userBinding("EMP_001")))
        `when`(organizationService.getOrganizationsByMembership(eq(21L), eq(9L)))
            .thenReturn(listOf(organization(11L), organization(12L)))
        `when`(
            bindingRepository.findByInternalIds(1L, BridgeEntityType.ORG, listOf(11L, 12L))
        ).thenReturn(mapOf(11L to orgBinding("ORG_A", 11L), 12L to orgBinding("ORG_B", 12L)))
        `when`(orgMembershipRelationRepository.listRelationsByMembership(21L, 9L)).thenReturn(
            listOf(
                net.uiam.dept.domain.entity.OrgMembershipRelationEntity(orgId = 11L, membershipId = 21L, isPrimary = false),
                net.uiam.dept.domain.entity.OrgMembershipRelationEntity(orgId = 12L, membershipId = 21L, isPrimary = true),
            ),
        )

        val resp = service.resolve(source(), net.uiam.bridge.domain.req.BridgeSubjectResolveReq(membershipUuid = "m-uuid-1"))

        assertEquals("m-uuid-1", resp.membershipUuid)
        assertEquals("alice", resp.username)
        assertEquals("EMP_001", resp.externalUserId)
        assertEquals("human", resp.accountType)
        assertEquals("ORG_B", resp.primaryOrgExternalId)
        assertEquals(listOf("ORG_A", "ORG_B"), resp.orgExternalIds)
        assertEquals("active", resp.memberStatus)
        assertEquals(60, resp.cacheTtlSeconds)
    }

    @Test
    fun `member without binding fails with external_mapping_not_found`() {
        `when`(membershipRepository.findMembershipByUuid("m-uuid-1")).thenReturn(member())
        `when`(bindingRepository.findByInternalIds(1L, BridgeEntityType.USER, listOf(21L))).thenReturn(emptyMap())

        val ex = assertThrows<ProblemException> {
            service.resolve(source(), net.uiam.bridge.domain.req.BridgeSubjectResolveReq(membershipUuid = "m-uuid-1"))
        }
        assertEquals("external_mapping_not_found", ex.code)
    }

    @Test
    fun `machine member without binding resolves as account_type system`() {
        for (memberType in listOf(MembershipEntity.MEMBER_TYPE_SERVICE_ACCOUNT, MembershipEntity.MEMBER_TYPE_AGENT)) {
            `when`(membershipRepository.findMembershipByUuid("m-uuid-1")).thenReturn(member(memberType = memberType))
            `when`(bindingRepository.findByInternalIds(1L, BridgeEntityType.USER, listOf(21L))).thenReturn(emptyMap())

            val resp = service.resolve(
                source(),
                net.uiam.bridge.domain.req.BridgeSubjectResolveReq(membershipUuid = "m-uuid-1"),
            )
            assertEquals("system", resp.accountType, "memberType=$memberType")
            assertNull(resp.externalUserId, "memberType=$memberType")
            assertEquals(listOf<String>(), resp.orgExternalIds, "memberType=$memberType")
            assertEquals("active", resp.memberStatus)
        }
    }

    @Test
    fun `disabled member is reported with member_status disabled`() {
        `when`(membershipRepository.findMembershipByUuid("m-uuid-1")).thenReturn(member(status = MembershipEntity.STATUS_DISABLED))
        `when`(
            bindingRepository.findByInternalIds(1L, BridgeEntityType.USER, listOf(21L))
        ).thenReturn(mapOf(21L to userBinding("EMP_001")))

        val resp = service.resolve(
            source(),
            net.uiam.bridge.domain.req.BridgeSubjectResolveReq(membershipUuid = "m-uuid-1"),
        )
        assertEquals("disabled", resp.memberStatus)
        assertEquals("EMP_001", resp.externalUserId)
    }

    @Test
    fun `membership of another tenant is not resolvable`() {
        `when`(membershipRepository.findMembershipByUuid("m-uuid-1")).thenReturn(member(tenantId = 2L))

        val ex = assertThrows<ProblemException> {
            service.resolve(source(), net.uiam.bridge.domain.req.BridgeSubjectResolveReq(membershipUuid = "m-uuid-1"))
        }
        assertEquals("resource_not_found", ex.code)
    }

    @Test
    fun `unknown membership uuid fails with resource_not_found`() {
        `when`(membershipRepository.findMembershipByUuid("nope")).thenReturn(null)

        val ex = assertThrows<ProblemException> {
            service.resolve(source(), net.uiam.bridge.domain.req.BridgeSubjectResolveReq(membershipUuid = "nope"))
        }
        assertEquals("resource_not_found", ex.code)
    }

    @Test
    fun `primary org without an org binding is reported as null`() {
        `when`(membershipRepository.findMembershipByUuid("m-uuid-1")).thenReturn(member())
        `when`(
            bindingRepository.findByInternalIds(1L, BridgeEntityType.USER, listOf(21L))
        ).thenReturn(mapOf(21L to userBinding("EMP_001")))
        `when`(organizationService.getOrganizationsByMembership(eq(21L), eq(9L)))
            .thenReturn(listOf(organization(11L)))
        `when`(bindingRepository.findByInternalIds(1L, BridgeEntityType.ORG, listOf(11L))).thenReturn(emptyMap())
        `when`(orgMembershipRelationRepository.listRelationsByMembership(21L, 9L)).thenReturn(
            listOf(
                net.uiam.dept.domain.entity.OrgMembershipRelationEntity(orgId = 11L, membershipId = 21L, isPrimary = true),
            ),
        )

        val resp = service.resolve(
            source(),
            net.uiam.bridge.domain.req.BridgeSubjectResolveReq(membershipUuid = "m-uuid-1"),
        )
        assertNull(resp.primaryOrgExternalId)
        assertEquals(listOf<String>(), resp.orgExternalIds)
    }
}
