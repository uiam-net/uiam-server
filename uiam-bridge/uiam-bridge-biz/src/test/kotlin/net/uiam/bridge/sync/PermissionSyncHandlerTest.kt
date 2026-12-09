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
import org.mockito.kotlin.argThat
import org.mockito.kotlin.eq
import net.uiam.authz.domain.entity.PermissionEntity
import net.uiam.authz.domain.req.PermissionCreateReq
import net.uiam.authz.domain.resp.PermissionResp
import net.uiam.authz.repository.PermissionRepository
import net.uiam.authz.service.ITenantPermissionService
import net.uiam.core.domain.entity.IdentitySourceBindingEntity
import net.uiam.core.domain.entity.IdentitySourceEntity
import net.uiam.core.domain.enums.bridge.BridgeEntityType
import net.uiam.core.repository.IdentitySourceBindingRepository
import net.uiam.core.repository.IdentitySourceRepository
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * PermissionSyncHandler 单测：
 *
 * - type=tool 按声明原样落库（api|menu|button|tool 白名单）；
 * - 同 code 存量权限被接管（adoption）而非重复创建，更新只动 name/path/method；
 * - 非法 type → validation_error。
 *
 * @author UIAM Team
 */
class PermissionSyncHandlerTest {

    private val bindingRepository = mock(IdentitySourceBindingRepository::class.java)
    private val tenantPermissionService = mock(ITenantPermissionService::class.java)
    private val permissionRepository = mock(PermissionRepository::class.java)

    private val bindingSupport = BridgeBindingSupport(bindingRepository)
    private val handler = PermissionSyncHandler(bindingSupport, tenantPermissionService, permissionRepository)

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

    private fun item(): MutableMap<String, Any?> = mutableMapOf(
        "external_id" to "p1",
        "code" to "erp:stock:view",
        "name" to "库存查询",
        "type" to "tool",
        "path" to "/erp/stock",
        "method" to "GET",
    )

    private fun binding(id: Long, internalId: Long?, payloadHash: String? = null) = IdentitySourceBindingEntity(
        id = id,
        uuid = "binding-$id",
        tenantId = 1L,
        spaceId = 9L,
        sourceId = 1L,
        entityType = BridgeEntityType.PERMISSION,
        externalId = "p1",
        internalId = internalId,
        managedBySource = true,
        payloadHash = payloadHash,
    )

    private fun permissionResp(internalId: Long, uuid: String) = PermissionResp(
        id = uuid,
        internalId = internalId,
        tenantId = "tenant-uuid-1",
        internalTenantId = 1L,
        code = "erp:stock:view",
        name = "库存查询",
        type = "tool",
    )

    @Test
    fun `tool type is stored as declared`() {
        `when`(bindingRepository.findByExternalId(1L, BridgeEntityType.PERMISSION, "p1")).thenReturn(null)
        `when`(permissionRepository.findByCode(1L, "erp:stock:view")).thenReturn(null)
        val created = mutableListOf<PermissionCreateReq>()
        `when`(tenantPermissionService.createTenantPermission(any())).thenAnswer { invocation ->
            created += invocation.getArgument<PermissionCreateReq>(0)
            permissionResp(61L, "perm-uuid-61")
        }
        val inserted = mutableListOf<IdentitySourceBindingEntity>()
        `when`(bindingRepository.insert(anyOrNull())).thenAnswer { invocation ->
            val entity = invocation.getArgument<IdentitySourceBindingEntity>(0)
            entity.id = 900L
            inserted += entity
            1
        }

        val outcome = handler.upsert(source, item())

        assertEquals(BridgeUpsertOutcome.CREATED, outcome)
        val createReq = created.single()
        assertEquals("erp:stock:view", createReq.code)
        assertEquals("库存查询", createReq.name)
        assertEquals("tool", createReq.type)
        assertEquals("/erp/stock", createReq.path)
        assertEquals("GET", createReq.method)
        assertEquals(61L, inserted.single().internalId)
    }

    @Test
    fun `existing permission with the same code is adopted`() {
        `when`(bindingRepository.findByExternalId(1L, BridgeEntityType.PERMISSION, "p1")).thenReturn(null)
        `when`(permissionRepository.findByCode(1L, "erp:stock:view"))
            .thenReturn(PermissionEntity(id = 51L, uuid = "perm-uuid-51", code = "erp:stock:view"))
        `when`(permissionRepository.findById(51L))
            .thenReturn(PermissionEntity(id = 51L, uuid = "perm-uuid-51", code = "erp:stock:view"))
        `when`(bindingRepository.findBoundInternalIds(1L, BridgeEntityType.PERMISSION, listOf(51L))).thenReturn(emptySet())
        val updated = mutableListOf<net.uiam.authz.domain.req.PermissionUpdateReq>()
        `when`(tenantPermissionService.updateTenantPermission(any(), any())).thenAnswer { invocation ->
            updated += invocation.getArgument<net.uiam.authz.domain.req.PermissionUpdateReq>(1)
            permissionResp(51L, "perm-uuid-51")
        }
        val inserted = mutableListOf<IdentitySourceBindingEntity>()
        `when`(bindingRepository.insert(anyOrNull())).thenAnswer { invocation ->
            val entity = invocation.getArgument<IdentitySourceBindingEntity>(0)
            entity.id = 901L
            inserted += entity
            1
        }

        val outcome = handler.upsert(source, item())

        assertEquals(BridgeUpsertOutcome.UPDATED, outcome)
        verify(tenantPermissionService, never()).createTenantPermission(any())
        verify(tenantPermissionService).updateTenantPermission(eq("perm-uuid-51"), any())
        val updateReq = updated.single()
        assertEquals("库存查询", updateReq.name)
        assertEquals("/erp/stock", updateReq.path)
        assertEquals("GET", updateReq.method)
        assertEquals(51L, inserted.single().internalId)
        assertEquals(bindingSupport.payloadHash(item()), inserted.single().payloadHash)
    }

    @Test
    fun `unknown type fails with validation_error`() {
        val payload = item().apply { put("type", "widget") }

        val ex = assertThrows<ProblemException> { handler.upsert(source, payload) }

        assertEquals("validation_error", ex.code)
        verify(tenantPermissionService, never()).createTenantPermission(any())
    }

    @Test
    fun `permission item without a source space fails with validation_error`() {
        // 权限是租户+空间作用域对象：源未绑定空间时条目业务失败（而非 createTenantPermission 的 invalid_parameter）
        val spacelessSource = IdentitySourceEntity(
            id = 1L, uuid = "src", tenantId = 1L, type = IdentitySourceRepository.SOURCE_TYPE_SIDECAR, status = 1, spaceId = null,
        )

        val ex = assertThrows<ProblemException> { handler.upsert(spacelessSource, item()) }

        assertEquals("validation_error", ex.code)
        verify(tenantPermissionService, never()).createTenantPermission(any())
        verify(permissionRepository, never()).findByCode(any(), any())
    }
}
