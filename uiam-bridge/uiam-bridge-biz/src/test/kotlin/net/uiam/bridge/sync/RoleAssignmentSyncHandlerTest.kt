package net.uiam.bridge.sync

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.mockito.kotlin.any
import org.mockito.kotlin.anyOrNull
import org.mockito.kotlin.eq
import net.uiam.authz.repository.SubjectRoleRepository
import net.uiam.authz.service.IRoleService
import net.uiam.core.domain.entity.IdentitySourceBindingEntity
import net.uiam.core.domain.entity.IdentitySourceEntity
import net.uiam.core.domain.enums.bridge.BridgeEntityType
import net.uiam.core.repository.IdentitySourceBindingRepository
import net.uiam.core.repository.IdentitySourceRepository
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * RoleAssignmentSyncHandler 单测：
 *
 * - grant：无直接分配行时 assignToUser，落绑定 internal_id = authz_subject_roles.id；
 * - revoke：removeFromUser 且保留绑定（不重绑内部 id）；
 * - user/role 绑定缺失 → 条目失败 external_mapping_not_found。
 *
 * @author UIAM Team
 */
class RoleAssignmentSyncHandlerTest {

    private val bindingRepository = mock(IdentitySourceBindingRepository::class.java)
    private val roleService = mock(IRoleService::class.java)
    private val subjectRoleRepository = mock(SubjectRoleRepository::class.java)

    private val bindingSupport = BridgeBindingSupport(bindingRepository)
    private val handler = RoleAssignmentSyncHandler(bindingSupport, roleService, subjectRoleRepository)

    private val source = IdentitySourceEntity(
        id = 1L,
        uuid = "01980000-0000-7000-8000-00000000aa01",
        tenantId = 1L,
        name = "老 ERP",
        code = "legacy-erp",
        type = IdentitySourceRepository.SOURCE_TYPE_SIDECAR,
        status = 1,
        spaceId = 9L,
    )

    private fun item(action: String = "grant"): MutableMap<String, Any?> = mutableMapOf(
        "external_id" to "ra-1",
        "user_external_id" to "e1",
        "role_external_id" to "r1",
        "action" to action,
    )

    private fun assignmentBinding(payloadHash: String? = null) = IdentitySourceBindingEntity(
        id = 950L,
        uuid = "binding-950",
        tenantId = 1L,
        spaceId = 9L,
        sourceId = 1L,
        entityType = BridgeEntityType.ROLE_ASSIGNMENT,
        externalId = "ra-1",
        internalId = 999L,
        managedBySource = true,
        payloadHash = payloadHash,
    )

    private fun stubInsert(): MutableList<IdentitySourceBindingEntity> {
        val inserted = mutableListOf<IdentitySourceBindingEntity>()
        `when`(bindingRepository.insert(anyOrNull())).thenAnswer { invocation ->
            val entity = invocation.getArgument<IdentitySourceBindingEntity>(0)
            entity.id = 951L
            inserted += entity
            1
        }
        return inserted
    }

    @Test
    fun `grant assigns the role and records the subject-role row id`() {
        `when`(bindingRepository.findByExternalId(1L, BridgeEntityType.ROLE_ASSIGNMENT, "ra-1")).thenReturn(null)
        `when`(bindingRepository.findByExternalId(1L, BridgeEntityType.USER, "e1"))
            .thenReturn(IdentitySourceBindingEntity(id = 910L, internalId = 11L, entityType = BridgeEntityType.USER, externalId = "e1"))
        `when`(bindingRepository.findByExternalId(1L, BridgeEntityType.ROLE, "r1"))
            .thenReturn(IdentitySourceBindingEntity(id = 911L, internalId = 31L, entityType = BridgeEntityType.ROLE, externalId = "r1"))
        // 分配前无直接行，分配后出现 row id 999
        `when`(subjectRoleRepository.findDirectAssignmentRowIds(11L, 9L))
            .thenReturn(emptyMap())
            .thenReturn(mapOf(31L to 999L))
        `when`(roleService.assignToUser(11L, 31L, 0, 9L)).thenReturn(true)
        val inserted = stubInsert()

        val outcome = handler.upsert(source, item())

        assertEquals(BridgeUpsertOutcome.CREATED, outcome)
        verify(roleService).assignToUser(11L, 31L, 0, 9L)
        val bindingEntity = inserted.single()
        assertEquals(999L, bindingEntity.internalId)
        assertEquals("ra-1", bindingEntity.externalId)
        assertEquals(bindingSupport.assignmentHash("e1", "r1", "grant"), bindingEntity.payloadHash)
    }

    @Test
    fun `revoke removes the assignment and keeps the binding`() {
        val existing = assignmentBinding(payloadHash = "stale")
        `when`(bindingRepository.findByExternalId(1L, BridgeEntityType.ROLE_ASSIGNMENT, "ra-1")).thenReturn(existing)
        `when`(bindingRepository.findByExternalId(1L, BridgeEntityType.USER, "e1"))
            .thenReturn(IdentitySourceBindingEntity(id = 910L, internalId = 11L, entityType = BridgeEntityType.USER, externalId = "e1"))
        `when`(bindingRepository.findByExternalId(1L, BridgeEntityType.ROLE, "r1"))
            .thenReturn(IdentitySourceBindingEntity(id = 911L, internalId = 31L, entityType = BridgeEntityType.ROLE, externalId = "r1"))

        val outcome = handler.upsert(source, item(action = "revoke"))

        assertEquals(BridgeUpsertOutcome.UPDATED, outcome)
        verify(roleService).removeFromUser(11L, 31L, 9L)
        // 绑定保留：不重绑内部 id、不插新行，只推进哈希基线
        verify(bindingRepository, never()).insert(anyOrNull())
        verify(bindingRepository, never()).updateInternalId(any(), any())
        verify(bindingRepository).markSynced(eq(950L), eq(bindingSupport.assignmentHash("e1", "r1", "revoke")), anyOrNull())
    }

    @Test
    fun `unknown user or role fails the item`() {
        `when`(bindingRepository.findByExternalId(1L, BridgeEntityType.ROLE_ASSIGNMENT, "ra-1")).thenReturn(null)
        `when`(bindingRepository.findByExternalId(1L, BridgeEntityType.USER, "e1")).thenReturn(null)

        val ex = assertThrows<ProblemException> { handler.upsert(source, item()) }

        assertEquals("external_mapping_not_found", ex.code)
        verify(roleService, never()).assignToUser(any(), any(), any(), anyOrNull())
    }

    @Test
    fun `invalid action fails with validation_error`() {
        val ex = assertThrows<ProblemException> { handler.upsert(source, item(action = "upsert")) }
        assertEquals("validation_error", ex.code)
    }
}
