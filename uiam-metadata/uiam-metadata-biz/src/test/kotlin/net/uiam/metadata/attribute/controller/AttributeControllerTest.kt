package net.uiam.metadata.attribute.controller

import tools.jackson.databind.json.JsonMapper
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.Mockito.`when`
import org.mockito.Mockito.inOrder
import org.mockito.Mockito.mock
import org.mockito.Mockito.verify
import net.uiam.core.context.RequestContext
import net.uiam.metadata.attribute.domain.entity.AttributeEntity
import net.uiam.metadata.attribute.domain.entity.AttributeRolePermissionEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.metadata.attribute.domain.req.CreateAttributeReq
import net.uiam.metadata.attribute.domain.req.ReorderAttributesReq
import net.uiam.metadata.attribute.domain.req.RolePermissionUpsertReq
import net.uiam.metadata.attribute.domain.resp.AttributeResp
import net.uiam.metadata.attribute.domain.resp.AttributeRolePermissionResp
import net.uiam.metadata.attribute.repository.AttributeRepository
import net.uiam.metadata.attribute.repository.AttributeRolePermissionRepository
import net.uiam.core.service.authz.IRoleUuidResolver
import net.uiam.metadata.attribute.service.AttributeServiceImpl
import net.uiam.metadata.attribute.service.IAttributeService
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.rest.problem.ProblemException
import net.uiam.metadata.attribute.service.AttributeValueCascadePort
import kotlin.reflect.full.memberProperties

/**
 * 扩展属性控制器单测（纯 Mockito，不连库、不起 Spring 上下文）。
 *
 * 覆盖 Task 11 契约：
 * - 控制器薄层委派（tenant/space 从 RequestContext 取）；
 * - 缺 space 上下文 → INVALID_PARAMETER（40021）；
 * - PUT /sort 委派 reorder 后返回全量列表；
 * - roleUuid → roleId 解析经 IRoleUuidResolver 桥接（未知角色 → ROLE_NOT_FOUND）；
 * - AttributeRolePermissionResp 以 role_uuid 寻址、不泄漏雪花 role_id。
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
class AttributeControllerTest {

    private val service: IAttributeService = mock(IAttributeService::class.java)
    private val objectMapper: tools.jackson.databind.ObjectMapper =
        tools.jackson.databind.json.JsonMapper.builder().findAndAddModules().build()
    private val validator: jakarta.validation.Validator =
        jakarta.validation.Validation.buildDefaultValidatorFactory().validator
    private val controller = AttributeController(service, objectMapper, validator)

    private val tenantId = 9L
    private val spaceId = 77L

    @BeforeEach
    fun setUp() {
        RequestContext.setTenantId(tenantId)
        RequestContext.setSpaceId(spaceId)
    }

    @AfterEach
    fun tearDown() {
        RequestContext.clear()
    }

    private fun assertErrorCode(errorCode: ErrorCodeEnum, block: () -> Unit): ProblemException {
        val exception = assertThrows(ProblemException::class.java, block)
        assertEquals(errorCode.problemCode, exception.code)
        return exception
    }

    // ================================ 字段定义端点 ================================

    @Test
    fun `create delegates to service with tenant and space from context`() {
        val req = CreateAttributeReq(
            fieldKey = "k_department",
            displayName = "部门",
            category = "custom",
            valueType = "text"
        )
        val resp = fieldResp("u1")
        `when`(service.create(tenantId, spaceId, req)).thenReturn(resp)

        val result = controller.create(req)

        assertSame(resp, result)
        verify(service).create(tenantId, spaceId, req)
    }

    @Test
    fun `missing space context fails with INVALID_PARAMETER`() {
        RequestContext.clearSpace()

        assertErrorCode(ErrorCodeEnum.INVALID_PARAMETER) {
            controller.page(null, null, null, null, null, 1, 20, null, null)
        }
        org.mockito.Mockito.verifyNoInteractions(service)
    }

    @Test
    fun `page delegates with legacy keyword and category filters merged into rsql`() {
        `when`(service.listByFilter(tenantId, spaceId, "category==label", "dep", null, 2, 10))
            .thenReturn(PageResult.of(listOf(fieldResp("u1")), 1, 2, 10))

        val result = controller.page(null, null, null, 2, 10, 1, 20, "dep", "label")

        assertEquals(1, result.data.size)
        verify(service).listByFilter(tenantId, spaceId, "category==label", "dep", null, 2, 10)
    }

    @Test
    fun `valueTypes returns static dictionary of all value type codes`() {
        val codes = controller.valueTypes().data.map { it.code }

        assertEquals(listOf("text", "number", "date", "select", "multiselect"), codes)
    }

    @Test
    fun `valueTypes without space context fails with INVALID_PARAMETER`() {
        RequestContext.clearSpace()

        assertErrorCode(ErrorCodeEnum.INVALID_PARAMETER) {
            controller.valueTypes()
        }
    }

    @Test
    fun `getByUuid delegates and returns detail resp`() {
        val resp = fieldResp("u1")
        `when`(service.getByUuid(tenantId, spaceId, "u1")).thenReturn(resp)

        assertSame(resp, controller.getByUuid("u1"))
    }

    @Test
    fun `update delegates with patch req`() {
        val req = net.uiam.metadata.attribute.domain.req.UpdateAttributeReq(displayName = "新名字")
        val resp = fieldResp("u1")
        `when`(service.update(tenantId, spaceId, "u1", req)).thenReturn(resp)

        val patch = objectMapper.readTree("""{"display_name":"新名字"}""")
        assertSame(resp, controller.update("u1", patch))
        verify(service).update(tenantId, spaceId, "u1", req)
    }

    @Test
    fun `update rejects explicit null with 40021 (no clearable fields on this resource)`() {
        val patch = objectMapper.readTree("""{"display_name":null}""")

        assertErrorCode(net.uiam.core.domain.enums.ErrorCodeEnum.VALIDATION_ERROR) {
            controller.update("u1", patch)
        }
    }

    @Test
    fun `delete delegates and returns no body`() {
        `when`(service.delete(tenantId, spaceId, "u1")).thenReturn(true)

        controller.delete("u1")

        verify(service).delete(tenantId, spaceId, "u1")
    }

    @Test
    fun `sort delegates with uuid list and returns full field list`() {
        val req = ReorderAttributesReq(fieldUuids = listOf("u1", "u2"))
        val reordered = listOf(fieldResp("u1"), fieldResp("u2"))
        `when`(service.list(tenantId, spaceId, null, null, 1, Long.MAX_VALUE))
            .thenReturn(PageResult.of(reordered, 2, 1, reordered.size.toLong()))

        val result = controller.sort(req)

        val inOrder = inOrder(service)
        inOrder.verify(service).reorder(tenantId, spaceId, listOf("u1", "u2"))
        inOrder.verify(service).list(tenantId, spaceId, null, null, 1, Long.MAX_VALUE)
        assertEquals(2, result.data.size)
        assertSame(reordered[1], result.data[1])
    }

    // ================================ 选项端点 ================================

    @Test
    fun `createOption delegates under parent field uuid`() {
        val req = net.uiam.metadata.attribute.domain.req.CreateOptionReq(label = "研发")
        val resp = net.uiam.metadata.attribute.domain.resp.AttributeOptionResp(
            uuid = "opt-1", label = "研发", value = "研发", color = null, sortOrder = 0
        )
        `when`(service.createOption(tenantId, spaceId, "u1", req)).thenReturn(resp)

        assertSame(resp, controller.createOption("u1", req))
    }

    @Test
    fun `updateOption and deleteOption delegate with option uuid`() {
        val updateReq = net.uiam.metadata.attribute.domain.req.UpdateOptionReq(label = "研发二部")
        `when`(service.updateOption(tenantId, spaceId, "opt-1", updateReq)).thenReturn(
            net.uiam.metadata.attribute.domain.resp.AttributeOptionResp(
                uuid = "opt-1", label = "研发二部", value = "研发", color = null, sortOrder = 0
            )
        )
        `when`(service.deleteOption(tenantId, spaceId, "opt-1")).thenReturn(true)

        controller.updateOption("opt-1", objectMapper.readTree("""{"label":"研发二部"}"""))
        controller.deleteOption("opt-1")

        verify(service).updateOption(tenantId, spaceId, "opt-1", updateReq, clearColor = false)
        verify(service).deleteOption(tenantId, spaceId, "opt-1")
    }

    // ================================ 角色权限端点 ================================

    @Test
    fun `upsertRolePermission delegates with roleUuid from path`() {
        `when`(service.upsertRolePermission(tenantId, spaceId, "u1", "role-1", false, true))
            .thenReturn(true)

        val result = controller.upsertRolePermission("u1", "role-1", RolePermissionUpsertReq(visible = false, editable = true))

        verify(service).upsertRolePermission(tenantId, spaceId, "u1", "role-1", false, true)
        assertEquals(true, result["success"])
    }

    @Test
    fun `deleteRolePermission delegates and listRolePermissions delegates`() {
        `when`(service.deleteRolePermission(tenantId, spaceId, "u1", "role-1")).thenReturn(true)
        `when`(service.listRolePermissions(tenantId, spaceId, "u1"))
            .thenReturn(listOf(AttributeRolePermissionResp(roleUuid = "role-1", visible = true, editable = false)))

        controller.deleteRolePermission("u1", "role-1")
        val listResult = controller.listRolePermissions("u1")

        verify(service).deleteRolePermission(tenantId, spaceId, "u1", "role-1")
        verify(service).listRolePermissions(tenantId, spaceId, "u1")
        assertEquals("role-1", listResult.data.single().roleUuid)
    }

    // ================================ roleUuid 解析接缝（真实服务 + mock 解析器） ================================

    @Test
    fun `upsertRolePermission fails closed with ROLE_NOT_FOUND when resolver misses role`() {
        val wired = wiredService(resolverRoleForTenant = null)

        assertErrorCode(ErrorCodeEnum.ROLE_NOT_FOUND) {
            wired.upsertRolePermission(tenantId, spaceId, "u1", "role-x", visible = true, editable = true)
        }
    }

    @Test
    fun `upsertRolePermission resolves roleId through injected resolver`() {
        val repo = mock(AttributeRepository::class.java)
        val permissionRepo = mock(AttributeRolePermissionRepository::class.java)
        val resolver = mock(IRoleUuidResolver::class.java)
        `when`(repo.findByUuid("u1")).thenReturn(activeField())
        `when`(resolver.findRoleIdByUuid(tenantId, "role-1")).thenReturn(555L)
        val wired = AttributeServiceImpl(repo, permissionRepo, mock(AttributeValueCascadePort::class.java), resolver)

        assertTrue(wired.upsertRolePermission(tenantId, spaceId, "u1", "role-1", visible = true, editable = false))

        val captor = ArgumentCaptor.forClass(AttributeRolePermissionEntity::class.java)
        verify(permissionRepo).upsert(captor.capture() ?: AttributeRolePermissionEntity())
        assertEquals(555L, captor.value.roleId)
    }

    @Test
    fun `listRolePermissions translates roleId to roleUuid and skips stale rows`() {
        val repo = mock(AttributeRepository::class.java)
        val permissionRepo = mock(AttributeRolePermissionRepository::class.java)
        val resolver = mock(IRoleUuidResolver::class.java)
        `when`(repo.findByUuid("u1")).thenReturn(activeField())
        `when`(permissionRepo.listByFieldId(tenantId, spaceId, 100L)).thenReturn(
            listOf(
                AttributeRolePermissionEntity(
                    tenantId = tenantId, spaceId = spaceId, fieldId = 100L,
                    roleId = 7L, visible = true, editable = false
                ),
                // 角色已被删除的陈旧行：反查不到 uuid → 不外泄
                AttributeRolePermissionEntity(
                    tenantId = tenantId, spaceId = spaceId, fieldId = 100L,
                    roleId = 8L, visible = false, editable = false
                )
            )
        )
        `when`(resolver.findRoleUuidsByRoleIds(tenantId, listOf(7L, 8L))).thenReturn(mapOf(7L to "role-uuid-7"))
        val wired = AttributeServiceImpl(repo, permissionRepo, mock(AttributeValueCascadePort::class.java), resolver)

        val result = wired.listRolePermissions(tenantId, spaceId, "u1")

        assertEquals(1, result.size)
        assertEquals("role-uuid-7", result.single().roleUuid)
        assertTrue(result.single().visible)
        assertFalse(result.single().editable)
    }

    // ================================ uuid 寻址契约 ================================

    @Test
    fun `AttributeRolePermissionResp addresses roles by uuid only`() {
        val propertyNames = AttributeRolePermissionResp::class.memberProperties.map { it.name }.toSet()
        assertTrue("roleUuid" in propertyNames, "resp must expose roleUuid")
        assertFalse("roleId" in propertyNames, "resp must not leak snowflake roleId")

        val json = JsonMapper().writeValueAsString(
            AttributeRolePermissionResp(roleUuid = "role-uuid-7", visible = true, editable = false)
        )
        assertTrue(json.contains("\"role_uuid\""), "json field must be role_uuid, got: $json")
        assertFalse(json.contains("role_id"), "json must not contain role_id, got: $json")
    }

    // ================================ 辅助 ================================

    /** roleUuid 解析失败（返回 null）的真实服务实例：验证 fail-closed ROLE_NOT_FOUND 路径 */
    private fun wiredService(resolverRoleForTenant: Long?): AttributeServiceImpl {
        val repo = mock(AttributeRepository::class.java)
        val permissionRepo = mock(AttributeRolePermissionRepository::class.java)
        val resolver = mock(IRoleUuidResolver::class.java)
        `when`(repo.findByUuid("u1")).thenReturn(activeField())
        `when`(resolver.findRoleIdByUuid(tenantId, "role-x")).thenReturn(resolverRoleForTenant)
        return AttributeServiceImpl(repo, permissionRepo, mock(AttributeValueCascadePort::class.java), resolver)
    }

    private fun activeField(id: Long = 100L) = AttributeEntity(
        id = id,
        uuid = "u1",
        tenantId = tenantId,
        spaceId = spaceId,
        fieldKey = "k_$id",
        displayName = "显示名$id",
        category = "custom",
        valueType = "text"
    )

    private fun fieldResp(uuid: String) = AttributeResp(
        uuid = uuid,
        fieldKey = "k_$uuid",
        displayName = "显示名",
        category = "custom",
        valueType = "text",
        required = false,
        filterable = false,
        listVisible = false,
        source = "custom",
        sortOrder = 0,
        options = null
    )
}
