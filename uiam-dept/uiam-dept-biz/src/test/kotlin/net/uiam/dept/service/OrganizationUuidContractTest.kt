package net.uiam.dept.service

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.Mockito.`when`
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.resp.MembershipResp
import net.uiam.core.service.authz.IRoleCheckService
import net.uiam.core.service.identity.IMembershipBaseService
import net.uiam.core.service.system.ITenantBaseService
import net.uiam.dept.controller.OrganizationController
import net.uiam.dept.domain.entity.OrganizationEntity
import net.uiam.dept.domain.enums.OrganizationTypeEnum
import net.uiam.dept.domain.resp.OrganizationResp
import net.uiam.dept.domain.convert.toResp
import tech.zhenbei.unilibs.rest.problem.ProblemException
import kotlin.reflect.full.memberProperties
import kotlin.reflect.jvm.jvmErasure

class OrganizationUuidContractTest {

    @Test
    fun `organization entity should expose legacy long id and uuid column`() {
        val propertyNames = OrganizationEntity::class.memberProperties.map { it.name }.toSet()
        assertTrue(propertyNames.contains("uuid"))
        assertEquals(Long::class, OrganizationEntity::class.memberProperties.associateBy { it.name }.getValue("id").returnType.jvmErasure)
    }

    @Test
    fun `organization response should expose uuid identifiers and hide internal ids`() {
        val properties = OrganizationResp::class.memberProperties.associateBy { it.name }

        assertEquals(String::class, properties.getValue("id").returnType.jvmErasure)
        assertEquals(Long::class, properties.getValue("internalId").returnType.jvmErasure)
        assertEquals(String::class, properties.getValue("tenantId").returnType.jvmErasure)
        assertEquals(Long::class, properties.getValue("internalTenantId").returnType.jvmErasure)
        assertEquals(String::class, properties.getValue("parentId").returnType.jvmErasure)
        assertEquals(Long::class, properties.getValue("internalParentId").returnType.jvmErasure)
        assertEquals(String::class, properties.getValue("leaderId").returnType.jvmErasure)
        assertEquals(Long::class, properties.getValue("internalLeaderId").returnType.jvmErasure)
    }

    @Test
    fun `organization conversion should map uuid identifiers and translate internal paths`() {
        val tenantUuid = "01972e5b-c90d-7f51-9fc6-111111111111"
        val parentUuid = "01972e5b-c90d-7f51-9fc6-222222222222"
        val orgUuid = "01972e5b-c90d-7f51-9fc6-333333333333"
        val leaderUuid = "01972e5b-c90d-7f51-9fc6-444444444444"

        val resp = OrganizationEntity().apply {
            id = 1001L
            uuid = orgUuid
            tenantId = 2002L
            parentId = 3003L
            leaderId = 4004L
            type = OrganizationTypeEnum.DEPARTMENT
            path = "/3003/1001/"
            parentPath = "/3003/"
            treePath = "/3003/1001/"
            name = "研发部"
        }.toResp(
            resolveTenantUuid = { if (it == 2002L) tenantUuid else null },
            resolveOrganizationUuid = {
                when (it) {
                    1001L -> orgUuid
                    3003L -> parentUuid
                    else -> null
                }
            },
            resolveLeaderUuid = { if (it == 4004L) leaderUuid else null }
        )

        assertEquals(orgUuid, resp.id)
        assertEquals(1001L, resp.internalId)
        assertEquals(tenantUuid, resp.tenantId)
        assertEquals(2002L, resp.internalTenantId)
        assertEquals(parentUuid, resp.parentId)
        assertEquals(3003L, resp.internalParentId)
        assertEquals(leaderUuid, resp.leaderId)
        assertEquals(4004L, resp.internalLeaderId)
        assertEquals("/$parentUuid/$orgUuid/", resp.path)
        assertEquals("/$parentUuid/", resp.parentPath)
        assertEquals("/$parentUuid/$orgUuid/", resp.treePath)
        assertEquals(OrganizationTypeEnum.DEPARTMENT, resp.type)
    }

    @Test
    fun `organization controller should resolve uuid path identifiers`() {
        val service = mock(IOrganizationService::class.java)
        val roleCheckService = mock(IRoleCheckService::class.java)
        val tenantService = mock(ITenantBaseService::class.java)
        val controller = OrganizationController(service, roleCheckService, tenantService, mock(IMembershipBaseService::class.java))
        val orgUuid = "01972e5b-c90d-7f51-9fc6-555555555555"

        `when`(roleCheckService.isSystemAdmin()).thenReturn(true)
        `when`(service.getByUuid(orgUuid)).thenReturn(
            OrganizationResp(
                id = orgUuid,
                internalId = 1001L,
                tenantId = "01972e5b-c90d-7f51-9fc6-666666666666",
                internalTenantId = 2002L,
                parentId = null,
                internalParentId = null,
                type = OrganizationTypeEnum.DEPARTMENT,
                code = "rd",
                name = "研发部",
                description = null,
                leaderId = null,
                internalLeaderId = null,
                parentPath = null,
                treePath = null,
                path = null,
                level = 0,
                sortOrder = 0,
                status = 1,
                quotaMaxUsers = 0,
                quotaMaxDepts = 0,
                createdAt = null,
                updatedAt = null
            )
        )

        val resp = controller.getById(orgUuid)

        assertEquals(orgUuid, resp.id)
    }

    // ========== 成员端点 §九.6 入参 uuid 化（addMember/removeMember membershipId 通道） ==========

    private val memberOrgUuid = "01972e5b-c90d-7f51-9fc6-777777777777"
    private val memberOrgInternalId = 1001L
    private val memberSpaceId = 42L

    @BeforeEach
    fun setUpMemberContext() = RequestContext.setSpaceId(memberSpaceId)

    @AfterEach
    fun tearDownMemberContext() = RequestContext.clear()

    private fun membershipResp(internalId: Long, uuid: String) = MembershipResp(
        id = uuid,
        internalId = internalId,
        tenantId = null,
        spaceId = null,
        username = null,
        memberType = null,
        status = null,
        isPrimary = null,
        createdAt = null,
        updatedAt = null
    )

    private fun memberController(
        service: IOrganizationService,
        membershipService: IMembershipBaseService
    ): OrganizationController {
        val roleCheckService = mock(IRoleCheckService::class.java)
        `when`(roleCheckService.isSystemAdmin()).thenReturn(true)
        return OrganizationController(
            service, roleCheckService, mock(ITenantBaseService::class.java), membershipService
        )
    }

    private fun stubOrg(service: IOrganizationService) {
        `when`(service.getByUuid(memberOrgUuid)).thenReturn(
            OrganizationResp(
                id = memberOrgUuid,
                internalId = memberOrgInternalId,
                tenantId = "01972e5b-c90d-7f51-9fc6-666666666666",
                internalTenantId = 2002L,
                parentId = null,
                internalParentId = null,
                type = OrganizationTypeEnum.DEPARTMENT,
                code = "rd",
                name = "研发部",
                description = null,
                leaderId = null,
                internalLeaderId = null,
                parentPath = null,
                treePath = null,
                path = null,
                level = 0,
                sortOrder = 0,
                status = 1,
                quotaMaxUsers = 0,
                quotaMaxDepts = 0,
                createdAt = null,
                updatedAt = null
            )
        )
    }

    @Test
    fun `addMember resolves membership uuid to internal id`() {
        val service = mock(IOrganizationService::class.java)
        val membershipService = mock(IMembershipBaseService::class.java)
        val controller = memberController(service, membershipService)
        stubOrg(service)
        val membershipUuid = "01972e5b-c90d-7f51-9fc6-888888888888"
        `when`(membershipService.getByUuid(membershipUuid)).thenReturn(membershipResp(55L, membershipUuid))
        `when`(service.addMember(memberOrgInternalId, 55L, memberSpaceId, true, "工程师")).thenReturn(true)

        val result = controller.addMember(memberOrgUuid, membershipUuid, true, "工程师")

        assertTrue(result)
        verify(service).addMember(memberOrgInternalId, 55L, memberSpaceId, true, "工程师")
    }

    @Test
    fun `addMember rejects unknown membership uuid with business error not 500`() {
        val service = mock(IOrganizationService::class.java)
        val membershipService = mock(IMembershipBaseService::class.java)
        val controller = memberController(service, membershipService)
        stubOrg(service)
        val unknownUuid = "01972e5b-c90d-7f51-9fc6-999999999999"
        `when`(membershipService.getByUuid(unknownUuid)).thenReturn(null)

        val ex = assertThrows(ProblemException::class.java) {
            controller.addMember(memberOrgUuid, unknownUuid, false, null)
        }
        assertEquals(ErrorCodeEnum.MEMBERSHIP_NOT_FOUND.problemCode, ex.code)
        verify(service, never()).addMember(
            org.mockito.ArgumentMatchers.anyLong(),
            org.mockito.ArgumentMatchers.anyLong(),
            org.mockito.ArgumentMatchers.anyLong(),
            org.mockito.ArgumentMatchers.anyBoolean(),
            org.mockito.ArgumentMatchers.any()
        )
    }

    @Test
    fun `addMember rejects malformed membership id with validation error`() {
        val service = mock(IOrganizationService::class.java)
        val membershipService = mock(IMembershipBaseService::class.java)
        val controller = memberController(service, membershipService)
        stubOrg(service)

        val ex = assertThrows(ProblemException::class.java) {
            controller.addMember(memberOrgUuid, "not-a-uuid", false, null)
        }
        assertEquals(ErrorCodeEnum.VALIDATION_ERROR.problemCode, ex.code)
    }

    @Test
    fun `addMember keeps legacy numeric id passthrough`() {
        val service = mock(IOrganizationService::class.java)
        val membershipService = mock(IMembershipBaseService::class.java)
        val controller = memberController(service, membershipService)
        stubOrg(service)
        `when`(service.addMember(memberOrgInternalId, 12345L, memberSpaceId, false, null)).thenReturn(true)

        val result = controller.addMember(memberOrgUuid, "12345", false, null)

        assertTrue(result)
        verify(membershipService, never()).getByUuid(org.mockito.ArgumentMatchers.anyString())
    }

    @Test
    fun `removeMember resolves membership uuid to internal id`() {
        val service = mock(IOrganizationService::class.java)
        val membershipService = mock(IMembershipBaseService::class.java)
        val controller = memberController(service, membershipService)
        stubOrg(service)
        val membershipUuid = "01972e5b-c90d-7f51-9fc6-888888888888"
        `when`(membershipService.getByUuid(membershipUuid)).thenReturn(membershipResp(55L, membershipUuid))
        `when`(service.removeMember(memberOrgInternalId, 55L, memberSpaceId)).thenReturn(true)

        val result = controller.removeMember(memberOrgUuid, membershipUuid)

        assertTrue(result)
        verify(service).removeMember(memberOrgInternalId, 55L, memberSpaceId)
    }

    @Test
    fun `removeMember rejects unknown membership uuid with business error not 500`() {
        val service = mock(IOrganizationService::class.java)
        val membershipService = mock(IMembershipBaseService::class.java)
        val controller = memberController(service, membershipService)
        stubOrg(service)
        val unknownUuid = "01972e5b-c90d-7f51-9fc6-999999999999"
        `when`(membershipService.getByUuid(unknownUuid)).thenReturn(null)

        val ex = assertThrows(ProblemException::class.java) {
            controller.removeMember(memberOrgUuid, unknownUuid)
        }
        assertEquals(ErrorCodeEnum.MEMBERSHIP_NOT_FOUND.problemCode, ex.code)
        verify(service, never()).removeMember(
            org.mockito.ArgumentMatchers.anyLong(),
            org.mockito.ArgumentMatchers.anyLong(),
            org.mockito.ArgumentMatchers.anyLong()
        )
    }

    @Test
    fun `removeMember rejects malformed membership id with validation error`() {
        val service = mock(IOrganizationService::class.java)
        val membershipService = mock(IMembershipBaseService::class.java)
        val controller = memberController(service, membershipService)
        stubOrg(service)

        val ex = assertThrows(ProblemException::class.java) {
            controller.removeMember(memberOrgUuid, "not-a-uuid")
        }
        assertEquals(ErrorCodeEnum.VALIDATION_ERROR.problemCode, ex.code)
    }
}
