package net.uiam.authz.service.impl

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import org.mockito.Mockito.`when`
import net.uiam.authz.domain.entity.RoleEntity
import net.uiam.authz.domain.enums.DataScopeEnum
import net.uiam.authz.domain.rag.RagDocumentCandidate
import net.uiam.authz.domain.rag.RagFilterDocumentsReq
import net.uiam.authz.domain.rag.RagSearchFilterReq
import net.uiam.authz.domain.resp.DataScopeResult
import net.uiam.authz.repository.SubjectRoleRepository
import net.uiam.authz.service.IPermissionService
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.resp.MembershipResp
import net.uiam.core.service.identity.IMembershipBaseService

class RagAuthorizationServiceTest {

    private val permissionService = Mockito.mock(IPermissionService::class.java)
    private val subjectRoleRepository = Mockito.mock(SubjectRoleRepository::class.java)
    private val membershipService = Mockito.mock(IMembershipBaseService::class.java)
    private val service = RagAuthorizationService(permissionService, subjectRoleRepository, membershipService, null)

    @BeforeEach
    fun setUp() {
        RequestContext.setTenantId(1L)
        RequestContext.setTenantCode("acme")
        RequestContext.setUserId(10L)
        `when`(membershipService.getById(10L)).thenReturn(
            MembershipResp(
                id = "mem-10",
                internalId = 10L,
                tenantId = "t-1",
                spaceId = null,
                username = "alice",
                memberType = "STANDARD",
                status = 1,
                isPrimary = true,
                createdAt = null,
                updatedAt = null
            )
        )
        `when`(permissionService.getUserDataScope(10L)).thenReturn(
            DataScopeResult(type = DataScopeEnum.DEPT_AND_SUB, deptIds = listOf("org-1", "org-2"), userId = "10")
        )
        `when`(subjectRoleRepository.selectAllEffectiveRoles(10L)).thenReturn(
            listOf(RoleEntity(id = 1L, code = "engineer"))
        )
    }

    @AfterEach
    fun tearDown() {
        RequestContext.clear()
    }

    @Test
    fun `searchFilter returns DataScope orgs, roles, and clamped classification levels`() {
        val resp = service.buildSearchFilter(
            RagSearchFilterReq(spaceUuid = "sp-1", maxDataClassification = "INTERNAL")
        )
        assertTrue(resp.allowed)
        assertEquals("DEPT_AND_SUB", resp.dataScope)
        assertEquals(listOf("org-1", "org-2"), resp.allowedOrgIds)
        assertEquals(listOf("engineer"), resp.allowedRoleCodes)
        assertEquals(listOf("PUBLIC", "INTERNAL"), resp.allowedClassificationLevels)
    }

    @Test
    fun `filterDocuments enforces space, classification ceiling, DataScope, and doc ACL`() {
        val resp = service.filterDocuments(
            RagFilterDocumentsReq(
                spaceUuid = "sp-1",
                maxDataClassification = "INTERNAL",
                documents = listOf(
                    RagDocumentCandidate(documentId = "doc-ok", spaceUuid = "sp-1", orgUuid = "org-1", classification = "INTERNAL"),
                    RagDocumentCandidate(documentId = "doc-secret", spaceUuid = "sp-1", orgUuid = "org-1", classification = "SECRET"),
                    RagDocumentCandidate(documentId = "doc-other-org", spaceUuid = "sp-1", orgUuid = "org-99", classification = "PUBLIC"),
                    RagDocumentCandidate(documentId = "doc-other-space", spaceUuid = "sp-2", orgUuid = "org-1", classification = "PUBLIC"),
                    RagDocumentCandidate(documentId = "doc-acl-deny", spaceUuid = "sp-1", orgUuid = "org-1", classification = "PUBLIC", allowedRoleCodes = listOf("finance"))
                )
            )
        )
        assertEquals(listOf("doc-ok"), resp.allowedDocumentIds)
        assertEquals(4, resp.deniedDocumentIds.size)
    }
}
