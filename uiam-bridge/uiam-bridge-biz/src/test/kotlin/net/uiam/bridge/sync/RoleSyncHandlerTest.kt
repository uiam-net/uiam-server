package net.uiam.bridge.sync

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.mockito.ArgumentMatchers.anyInt
import org.mockito.ArgumentMatchers.anyLong
import org.mockito.kotlin.any
import org.mockito.kotlin.anyOrNull
import org.mockito.kotlin.argThat
import org.mockito.kotlin.eq
import net.uiam.authz.domain.entity.PermissionEntity
import net.uiam.authz.domain.req.CreateRoleReq
import net.uiam.authz.domain.req.UpdateRoleReq
import net.uiam.authz.domain.resp.RoleResp
import net.uiam.authz.repository.PermissionRepository
import net.uiam.authz.service.IRoleService
import net.uiam.core.domain.entity.IdentitySourceBindingEntity
import net.uiam.core.domain.entity.IdentitySourceEntity
import net.uiam.core.domain.enums.bridge.BridgeEntityType
import net.uiam.core.domain.enums.bridge.SovereigntyMode
import net.uiam.core.repository.IdentitySourceBindingRepository
import net.uiam.core.repository.IdentitySourceRepository
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * RoleSyncHandler 单测：
 *
 * - 角色创建 + permission_codes 全量绑定（code → 权限 uuid，assignPermissions）；
 * - 未知权限 code → 条目失败 external_mapping_not_found；
 * - hybrid 下 claimed 角色 → SKIPPED_CLAIMED。
 *
 * @author UIAM Team
 */
class RoleSyncHandlerTest {

    private val bindingRepository = mock(IdentitySourceBindingRepository::class.java)
    private val roleService = mock(IRoleService::class.java)
    private val permissionRepository = mock(PermissionRepository::class.java)

    private val bindingSupport = BridgeBindingSupport(bindingRepository)
    private val handler = RoleSyncHandler(bindingSupport, roleService, permissionRepository)

    private val source = IdentitySourceEntity(
        id = 1L,
        uuid = "01980000-0000-7000-8000-00000000aa01",
        tenantId = 1L,
        name = "老 ERP",
        code = "legacy-erp",
        type = IdentitySourceRepository.SOURCE_TYPE_SIDECAR,
        status = 1,
        spaceId = 9L,
        sovereigntyMode = SovereigntyMode.ERP_MASTER,
    )

    private fun item(): MutableMap<String, Any?> = mutableMapOf(
        "external_id" to "r1",
        "code" to "erp_admin",
        "name" to "ERP 管理员",
        "description" to "老 ERP 同步角色",
        "permission_codes" to listOf("perm.a", "perm.b"),
    )

    private fun binding(
        id: Long,
        internalId: Long?,
        payloadHash: String? = null,
        managedBySource: Boolean = true,
    ) = IdentitySourceBindingEntity(
        id = id,
        uuid = "binding-$id",
        tenantId = 1L,
        spaceId = 9L,
        sourceId = 1L,
        entityType = BridgeEntityType.ROLE,
        externalId = "r1",
        internalId = internalId,
        managedBySource = managedBySource,
        payloadHash = payloadHash,
    )

    private fun roleResp(
        parentRoleUuid: String? = null,
        maxMembers: Int? = null,
        status: Int = 1,
    ) = RoleResp(
        id = "role-uuid-31",
        internalId = 31L,
        tenantId = "tenant-uuid-1",
        internalTenantId = 1L,
        name = "ERP 管理员",
        code = "erp_admin",
        type = "CUSTOM",
        parentRoleUuid = parentRoleUuid,
        maxMembers = maxMembers,
        status = status,
        sort = 0,
        isDefault = false,
        description = null,
        remark = null,
        createdAt = null,
    )

    @Test
    fun `role is created and its permission codes bound`() {
        `when`(bindingRepository.findByExternalId(1L, BridgeEntityType.ROLE, "r1")).thenReturn(null)
        `when`(roleService.getByCode(1L, "erp_admin")).thenReturn(null)
        val created = mutableListOf<CreateRoleReq>()
        `when`(roleService.create(any())).thenAnswer { invocation ->
            created += invocation.getArgument<CreateRoleReq>(0)
            roleResp()
        }
        `when`(permissionRepository.findByCode(1L, "perm.a")).thenReturn(PermissionEntity(id = 3L, uuid = "perm-uuid-a", code = "perm.a"))
        `when`(permissionRepository.findByCode(1L, "perm.b")).thenReturn(PermissionEntity(id = 4L, uuid = "perm-uuid-b", code = "perm.b"))
        val inserted = mutableListOf<IdentitySourceBindingEntity>()
        `when`(bindingRepository.insert(anyOrNull())).thenAnswer { invocation ->
            val entity = invocation.getArgument<IdentitySourceBindingEntity>(0)
            entity.id = 800L
            inserted += entity
            1
        }

        val outcome = handler.upsert(source, item())

        assertEquals(BridgeUpsertOutcome.CREATED, outcome)
        val createReq = created.single()
        assertEquals(1L, createReq.tenantId)
        assertEquals("ERP 管理员", createReq.name)
        assertEquals("erp_admin", createReq.code)
        verify(roleService).assignPermissions(31L, listOf("perm-uuid-a", "perm-uuid-b"), null)
        assertEquals(31L, inserted.single().internalId)
        assertEquals(bindingSupport.payloadHash(item()), inserted.single().payloadHash)
        // 条目无 status 键（缺省 active）：新建角色不再走状态更新
        verify(roleService, never()).updateStatus(anyLong(), anyInt())
    }

    @Test
    fun `unknown permission code fails the item`() {
        `when`(bindingRepository.findByExternalId(1L, BridgeEntityType.ROLE, "r1")).thenReturn(null)
        `when`(roleService.getByCode(1L, "erp_admin")).thenReturn(null)
        `when`(roleService.create(any())).thenReturn(
            roleResp(),
        )
        `when`(permissionRepository.findByCode(1L, "perm.a")).thenReturn(null)

        val ex = assertThrows<ProblemException> { handler.upsert(source, item()) }

        assertEquals("external_mapping_not_found", ex.code)
        verify(roleService, never()).assignPermissions(any(), any(), anyOrNull())
        verify(bindingRepository, never()).insert(anyOrNull())
    }

    @Test
    fun `claimed role is skipped`() {
        val hybridSource = IdentitySourceEntity(
            id = 1L, uuid = "src", tenantId = 1L, type = IdentitySourceRepository.SOURCE_TYPE_SIDECAR,
            status = 1, spaceId = 9L, sovereigntyMode = SovereigntyMode.HYBRID,
        )
        val claimed = binding(id = 801L, internalId = 31L, managedBySource = false)
        `when`(bindingRepository.findByExternalId(1L, BridgeEntityType.ROLE, "r1")).thenReturn(claimed)

        val outcome = handler.upsert(hybridSource, item())

        assertEquals(BridgeUpsertOutcome.SKIPPED_CLAIMED, outcome)
        verify(roleService, never()).create(any())
        verify(roleService, never()).update(any())
        verify(roleService, never()).assignPermissions(any(), any(), anyOrNull())
    }

    @Test
    fun `existing role is updated with name and description`() {
        val existing = binding(id = 802L, internalId = 31L, payloadHash = "stale")
        `when`(bindingRepository.findByExternalId(1L, BridgeEntityType.ROLE, "r1")).thenReturn(existing)
        // 服务侧现值带父角色与基数上限：条目不携带，更新请求必须原样回传（否则被全量语义清掉）
        `when`(roleService.getById(31L)).thenReturn(roleResp(parentRoleUuid = "role-uuid-parent", maxMembers = 10))
        val updates = mutableListOf<UpdateRoleReq>()
        `when`(roleService.update(any())).thenAnswer { invocation ->
            updates += invocation.getArgument<UpdateRoleReq>(0)
            roleResp(parentRoleUuid = "role-uuid-parent", maxMembers = 10)
        }
        `when`(permissionRepository.findByCode(1L, "perm.a")).thenReturn(PermissionEntity(id = 3L, uuid = "perm-uuid-a", code = "perm.a"))
        `when`(permissionRepository.findByCode(1L, "perm.b")).thenReturn(PermissionEntity(id = 4L, uuid = "perm-uuid-b", code = "perm.b"))

        val outcome = handler.upsert(source, item())

        assertEquals(BridgeUpsertOutcome.UPDATED, outcome)
        val req = updates.single()
        assertEquals(31L, req.id)
        assertEquals("ERP 管理员", req.name)
        assertEquals("老 ERP 同步角色", req.description)
        assertEquals("erp_admin", req.code, "authz_roles.code NOT NULL：code 必须随条目回传")
        assertEquals("role-uuid-parent", req.parentRoleUuid, "条目不携带父角色：必须回传服务侧现值")
        assertEquals(10, req.maxMembers, "条目不携带基数上限：必须回传服务侧现值")
        verify(roleService).assignPermissions(31L, listOf("perm-uuid-a", "perm-uuid-b"), null)
        verify(bindingRepository).markSynced(eq(802L), anyOrNull(), any())
        // 条目无 status 键：不动状态
        verify(roleService, never()).updateStatus(anyLong(), anyInt())
    }

    @Test
    fun `absent permission_codes key leaves permissions untouched`() {
        val existing = binding(id = 803L, internalId = 31L, payloadHash = "stale")
        `when`(bindingRepository.findByExternalId(1L, BridgeEntityType.ROLE, "r1")).thenReturn(existing)
        `when`(roleService.update(any())).thenReturn(roleResp())

        val payload = item().apply { remove("permission_codes") }
        val outcome = handler.upsert(source, payload)

        assertEquals(BridgeUpsertOutcome.UPDATED, outcome)
        verify(roleService, never()).assignPermissions(any(), any(), anyOrNull())
    }

    // ================================ 状态同步（Finding 1 裁定） ================================

    @Test
    fun `disabled status is applied after create`() {
        `when`(bindingRepository.findByExternalId(1L, BridgeEntityType.ROLE, "r1")).thenReturn(null)
        `when`(roleService.getByCode(1L, "erp_admin")).thenReturn(null)
        `when`(roleService.create(any())).thenReturn(roleResp())
        `when`(roleService.updateStatus(31L, 0)).thenReturn(roleResp())
        `when`(bindingRepository.insert(anyOrNull())).thenAnswer { invocation ->
            invocation.getArgument<IdentitySourceBindingEntity>(0).also { it.id = 810L }
            1
        }

        val payload = item().apply {
            remove("permission_codes")
            put("status", "disabled")
        }
        val outcome = handler.upsert(source, payload)

        assertEquals(BridgeUpsertOutcome.CREATED, outcome)
        verify(roleService).updateStatus(31L, 0)
    }

    @Test
    fun `changed status is applied on update`() {
        val existing = binding(id = 811L, internalId = 31L, payloadHash = "stale")
        `when`(bindingRepository.findByExternalId(1L, BridgeEntityType.ROLE, "r1")).thenReturn(existing)
        `when`(roleService.getById(31L)).thenReturn(roleResp())
        `when`(roleService.update(any())).thenReturn(roleResp())
        `when`(roleService.updateStatus(31L, 0)).thenReturn(roleResp())
        `when`(permissionRepository.findByCode(1L, "perm.a")).thenReturn(PermissionEntity(id = 3L, uuid = "perm-uuid-a", code = "perm.a"))
        `when`(permissionRepository.findByCode(1L, "perm.b")).thenReturn(PermissionEntity(id = 4L, uuid = "perm-uuid-b", code = "perm.b"))

        val payload = item().apply { put("status", "disabled") }
        val outcome = handler.upsert(source, payload)

        assertEquals(BridgeUpsertOutcome.UPDATED, outcome)
        verify(roleService).updateStatus(31L, 0)
    }

    @Test
    fun `unchanged status is not re-applied on update`() {
        val existing = binding(id = 812L, internalId = 31L, payloadHash = "stale")
        `when`(bindingRepository.findByExternalId(1L, BridgeEntityType.ROLE, "r1")).thenReturn(existing)
        `when`(roleService.getById(31L)).thenReturn(roleResp())
        `when`(roleService.update(any())).thenReturn(roleResp())

        val payload = item().apply {
            put("status", "active")
            remove("permission_codes")
        }
        val outcome = handler.upsert(source, payload)

        assertEquals(BridgeUpsertOutcome.UPDATED, outcome)
        verify(roleService, never()).updateStatus(anyLong(), anyInt())
    }
}
