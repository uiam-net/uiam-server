package net.uiam.metadata.attribute.service

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.ArgumentMatchers.anyLong
import org.mockito.ArgumentMatchers.anyString
import org.mockito.ArgumentMatchers.eq
import org.mockito.ArgumentMatchers.isNull
import org.mockito.Mockito.`when`
import org.mockito.Mockito.any
import org.mockito.Mockito.inOrder
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import net.uiam.metadata.attribute.domain.entity.AttributeEntity
import net.uiam.metadata.attribute.domain.entity.AttributeOptionEntity
import net.uiam.metadata.attribute.domain.entity.AttributeRolePermissionEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.metadata.attribute.domain.req.CreateAttributeReq
import net.uiam.metadata.attribute.domain.req.CreateOptionReq
import net.uiam.metadata.attribute.domain.req.UpdateAttributeReq
import net.uiam.metadata.attribute.domain.resp.AttributeOptionResp
import net.uiam.metadata.attribute.repository.AttributeRepository
import net.uiam.metadata.attribute.repository.AttributeRolePermissionRepository
import tech.zhenbei.unilibs.rest.problem.ProblemException
import net.uiam.metadata.attribute.service.AttributeValueCascadePort

/**
 * 扩展属性服务单测（纯 Mockito，不连库）。
 *
 * 覆盖 Task 10 契约：create 校验、delete 级联顺序、reorder 全覆盖校验、
 * resolveAccess 三例、update 不可变字段守卫、validateSearchFields、roleUuid 解析接缝。
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
class AttributeServiceImplTest {

    private val repo: AttributeRepository = mock(AttributeRepository::class.java)
    private val permissionRepo: AttributeRolePermissionRepository =
        mock(AttributeRolePermissionRepository::class.java)
    private val cascadePort: AttributeValueCascadePort = mock(AttributeValueCascadePort::class.java)
    private val service = AttributeServiceImpl(repo, permissionRepo, cascadePort)

    private val tenantId = 9L
    private val spaceId = 77L

    private fun activeField(
        id: Long = 100L,
        uuid: String = "field-uuid-$id",
        fieldKey: String = "k_$id",
        valueType: String = "text",
        category: String = "custom",
        filterable: Boolean = false,
        sortOrder: Int = 0,
        spaceId: Long = this.spaceId,
        tenantId: Long = this.tenantId,
    ) = AttributeEntity(
        id = id,
        uuid = uuid,
        tenantId = tenantId,
        spaceId = spaceId,
        fieldKey = fieldKey,
        displayName = "显示名$id",
        category = category,
        valueType = valueType,
        filterable = filterable,
        sortOrder = sortOrder,
    )

    private fun option(
        id: Long = 501L,
        fieldId: Long = 100L,
        uuid: String = "option-uuid-$id",
        sortOrder: Int = 0,
        spaceId: Long = this.spaceId,
        tenantId: Long = this.tenantId,
    ) = AttributeOptionEntity(
        id = id,
        uuid = uuid,
        tenantId = tenantId,
        spaceId = spaceId,
        fieldId = fieldId,
        optionLabel = "选项$id",
        optionValue = "v_$id",
        sortOrder = sortOrder,
    )

    private fun perm(
        visible: Boolean = true,
        editable: Boolean = true,
        roleId: Long = 7L,
    ) = AttributeRolePermissionEntity(
        tenantId = tenantId,
        spaceId = spaceId,
        fieldId = 100L,
        roleId = roleId,
        visible = visible,
        editable = editable,
    )

    private fun createReq(
        fieldKey: String = "k",
        displayName: String = "显示名",
        category: String = "custom",
        valueType: String = "text",
    ) = CreateAttributeReq(
        fieldKey = fieldKey,
        displayName = displayName,
        category = category,
        valueType = valueType,
    )

    private fun assertErrorCode(errorCode: ErrorCodeEnum, block: () -> Unit): ProblemException {
        val exception = assertThrows(ProblemException::class.java, block)
        assertEquals(errorCode.problemCode, exception.code)
        return exception
    }

    // Mockito 的 any()/capture() 在注册匹配器后返回 null，直接传给 Kotlin 非空参数会抛
    // "must not be null" NPE —— 用 elvis 提供非空占位值（匹配以已注册 matcher 为准，
    // 实参被 Mockito 忽略），语义等价 mockito-kotlin 的 any()（仓库不引 mockito-kotlin，Task 6 裁定）。
    private fun anyField(): AttributeEntity =
        org.mockito.ArgumentMatchers.any(AttributeEntity::class.java) ?: AttributeEntity()

    private fun anyOption(): AttributeOptionEntity =
        org.mockito.ArgumentMatchers.any(AttributeOptionEntity::class.java) ?: AttributeOptionEntity()

    private fun anyPermission(): AttributeRolePermissionEntity =
        org.mockito.ArgumentMatchers.any(AttributeRolePermissionEntity::class.java)
            ?: AttributeRolePermissionEntity()

    private fun anyOrders(): Map<Long, Int> =
        org.mockito.ArgumentMatchers.any() ?: emptyMap()

    // ================================ create ================================

    @Test
    fun `create rejects duplicated field key within space`() {
        `when`(repo.findByFieldKey(tenantId, spaceId, "k")).thenReturn(activeField(fieldKey = "k"))

        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_KEY_DUPLICATED) {
            service.create(tenantId, spaceId, createReq())
        }
        verify(repo, never()).insert(anyField())
    }

    @Test
    fun `create rejects label category with non multiselect value type`() {
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_VALUE_INVALID) {
            service.create(tenantId, spaceId, createReq(category = "label", valueType = "text"))
        }
        verify(repo, never()).insert(anyField())
    }

    @Test
    fun `create rejects unknown category or value type code`() {
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_VALUE_INVALID) {
            service.create(tenantId, spaceId, createReq(category = "unknown"))
        }
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_VALUE_INVALID) {
            service.create(tenantId, spaceId, createReq(valueType = "blob"))
        }
        verify(repo, never()).insert(anyField())
    }

    @Test
    fun `create inserts with defaults and generated uuid and appended sort order`() {
        `when`(repo.findByFieldKey(tenantId, spaceId, "new_key")).thenReturn(null)
        `when`(repo.listBySpace(tenantId, spaceId)).thenReturn(listOf(activeField(id = 100L, sortOrder = 3)))
        `when`(repo.insert(anyField())).thenReturn(1)

        val resp = service.create(
            tenantId, spaceId,
            CreateAttributeReq(fieldKey = "new_key", displayName = "部门", category = "custom", valueType = "select")
        )

        val captor = ArgumentCaptor.forClass(AttributeEntity::class.java)
        verify(repo).insert(captor.capture() ?: AttributeEntity())
        val saved = captor.value
        assertEquals(tenantId, saved.tenantId)
        assertEquals(spaceId, saved.spaceId)
        assertEquals("custom", saved.source)
        assertEquals("USER", saved.objectType)
        assertEquals(4, saved.sortOrder)
        assertTrue(saved.uuid!!.isNotBlank())
        assertEquals(saved.uuid, resp.uuid)
        assertEquals("new_key", resp.fieldKey)
        assertEquals(emptyList<AttributeOptionResp>(), resp.options)
    }

    // ================================ update（patch 语义 + 不可变守卫） ================================

    @Test
    fun `update rejects changing immutable field key`() {
        `when`(repo.findByUuid("u1")).thenReturn(activeField(id = 100L, uuid = "u1", fieldKey = "k"))

        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID) {
            service.update(tenantId, spaceId, "u1", UpdateAttributeReq(fieldKey = "other"))
        }
        verify(repo, never()).update(anyField())
    }

    @Test
    fun `update rejects changing immutable category or value type`() {
        `when`(repo.findByUuid("u1")).thenReturn(activeField(id = 100L, uuid = "u1"))

        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID) {
            service.update(tenantId, spaceId, "u1", UpdateAttributeReq(category = "label"))
        }
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID) {
            service.update(tenantId, spaceId, "u1", UpdateAttributeReq(valueType = "number"))
        }
        verify(repo, never()).update(anyField())
    }

    @Test
    fun `update patches only provided fields and keeps null as no change`() {
        val current = activeField(
            id = 100L, uuid = "u1", fieldKey = "k", valueType = "text",
            category = "custom", filterable = true, sortOrder = 2
        )
        `when`(repo.findByUuid("u1")).thenReturn(current)
        `when`(repo.update(anyField())).thenReturn(1)

        val resp = service.update(tenantId, spaceId, "u1", UpdateAttributeReq(displayName = "新名字", required = true))

        val captor = ArgumentCaptor.forClass(AttributeEntity::class.java)
        verify(repo).update(captor.capture() ?: AttributeEntity())
        val saved = captor.value
        assertEquals("新名字", saved.displayName)
        assertEquals(true, saved.required)
        // null = 不改
        assertEquals("k", saved.fieldKey)
        assertEquals("custom", saved.category)
        assertEquals("text", saved.valueType)
        assertEquals(true, saved.filterable)
        assertEquals(2, saved.sortOrder)
        assertEquals("新名字", resp.displayName)
        assertNull(resp.options)
    }

    // ================================ delete 级联（binding 顺序） ================================

    @Test
    fun `delete cascades value cleanup, option soft delete and permission hard delete in order`() {
        `when`(repo.findByUuid("field-uuid-100")).thenReturn(activeField(id = 100L, uuid = "field-uuid-100"))
        `when`(repo.listOptionsByFieldId(100L)).thenReturn(listOf(option(id = 501L), option(id = 502L)))

        assertTrue(service.delete(tenantId, spaceId, "field-uuid-100"))

        val inOrder = inOrder(repo, cascadePort, permissionRepo)
        inOrder.verify(repo).softDelete(eq(100L), isNull())
        inOrder.verify(cascadePort).clearValuesForToken(tenantId, spaceId, "f_100")
        inOrder.verify(repo).softDeleteOption(eq(501L), isNull())
        inOrder.verify(repo).softDeleteOption(eq(502L), isNull())
        inOrder.verify(permissionRepo).deleteByFieldId(tenantId, spaceId, 100L)
    }

    @Test
    fun `delete throws when field missing`() {
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_NOT_FOUND) {
            service.delete(tenantId, spaceId, "missing-uuid")
        }
        verify(cascadePort, never()).clearValuesForToken(anyLong(), anyLong(), anyString())
    }

    @Test
    fun `delete throws when field belongs to foreign space`() {
        `when`(repo.findByUuid("foreign")).thenReturn(activeField(id = 300L, uuid = "foreign", spaceId = 999L))

        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_NOT_FOUND) {
            service.delete(tenantId, spaceId, "foreign")
        }
        verify(repo, never()).softDelete(anyLong(), any())
    }

    // ================================ reorder ================================

    @Test
    fun `reorder rejects list not covering all active fields`() {
        `when`(repo.listBySpace(tenantId, spaceId)).thenReturn(
            listOf(activeField(id = 100L, uuid = "u1"), activeField(id = 200L, uuid = "u2"))
        )

        // 少
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID) {
            service.reorder(tenantId, spaceId, listOf("u1"))
        }
        // 多
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID) {
            service.reorder(tenantId, spaceId, listOf("u1", "u2", "u3"))
        }
        // 重复
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID) {
            service.reorder(tenantId, spaceId, listOf("u1", "u1", "u2"))
        }
        verify(repo, never()).updateSortOrders(anyOrders())
    }

    @Test
    fun `reorder writes zero based sort orders following submitted order`() {
        `when`(repo.listBySpace(tenantId, spaceId)).thenReturn(
            listOf(activeField(id = 100L, uuid = "u1"), activeField(id = 200L, uuid = "u2"))
        )

        service.reorder(tenantId, spaceId, listOf("u2", "u1"))

        verify(repo).updateSortOrders(mapOf(200L to 0, 100L to 1))
    }

    // ================================ resolveAccess（纯函数三例） ================================

    @Test
    fun `resolveAccess inherits defaults when no overrides`() {
        assertEquals(AttributeAccess(visible = true, editable = true), AttributeServiceImpl.resolveAccess(overrides = emptyList()))
    }

    @Test
    fun `resolveAccess grants visible when any override visible`() {
        val access = AttributeServiceImpl.resolveAccess(
            overrides = listOf(perm(visible = true, editable = false))
        )
        assertTrue(access.visible)
        assertFalse(access.editable)
    }

    @Test
    fun `resolveAccess false and true overrides coexist grants visible`() {
        val access = AttributeServiceImpl.resolveAccess(
            overrides = listOf(perm(visible = false, editable = true), perm(visible = true, editable = false))
        )
        // visible = 任一覆盖行 visible → true；editable = visible && 任一覆盖行 editable → true
        assertTrue(access.visible)
        assertTrue(access.editable)
    }

    @Test
    fun `resolveAccess denies everything when all overrides invisible`() {
        assertEquals(
            AttributeAccess(visible = false, editable = false),
            AttributeServiceImpl.resolveAccess(overrides = listOf(perm(visible = false, editable = true)))
        )
    }

    // ================================ listFieldsWithRoleAccess ================================

    @Test
    fun `listFieldsWithRoleAccess keeps only fields visible to any role override`() {
        `when`(repo.listBySpace(tenantId, spaceId)).thenReturn(
            listOf(
                activeField(id = 100L, uuid = "u1", valueType = "select"),
                activeField(id = 200L, uuid = "u2"),
                activeField(id = 300L, uuid = "u3"),
            )
        )
        `when`(permissionRepo.listByFieldAndRoles(tenantId, spaceId, 100L, listOf(7L)))
            .thenReturn(listOf(perm(visible = false)))
        `when`(permissionRepo.listByFieldAndRoles(tenantId, spaceId, 200L, listOf(7L)))
            .thenReturn(listOf(perm(visible = false), perm(visible = true)))
        `when`(permissionRepo.listByFieldAndRoles(tenantId, spaceId, 300L, listOf(7L)))
            .thenReturn(emptyList())

        val visible = service.listFieldsWithRoleAccess(tenantId, spaceId, listOf(7L))

        // u1 全覆盖不可见 → 隐藏；u2 任一可见 → 保留；u3 无覆盖 → 继承默认可见
        assertEquals(listOf("u2", "u3"), visible.map { it.uuid })
    }

    // ================================ 选项管理 ================================

    @Test
    fun `createOption validates parent field ownership and appends sort order`() {
        `when`(repo.findByUuid("u1")).thenReturn(activeField(id = 100L, uuid = "u1"))
        `when`(repo.listOptionsByFieldId(100L)).thenReturn(listOf(option(id = 501L, sortOrder = 2)))
        `when`(repo.insertOption(anyOption())).thenReturn(1)

        val resp = service.createOption(tenantId, spaceId, "u1", CreateOptionReq(label = "选项", value = "opt_v", color = "#ffffff"))

        val captor = ArgumentCaptor.forClass(AttributeOptionEntity::class.java)
        verify(repo).insertOption(captor.capture() ?: AttributeOptionEntity())
        val saved = captor.value
        assertEquals(tenantId, saved.tenantId)
        assertEquals(spaceId, saved.spaceId)
        assertEquals(100L, saved.fieldId)
        assertEquals("opt_v", saved.optionValue)
        assertEquals(3, saved.sortOrder)
        assertTrue(saved.uuid!!.isNotBlank())
        assertEquals("选项", resp.label)
    }

    @Test
    fun `createOption throws when parent field missing`() {
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_NOT_FOUND) {
            service.createOption(tenantId, spaceId, "missing", CreateOptionReq(label = "选项"))
        }
        verify(repo, never()).insertOption(anyOption())
    }

    @Test
    fun `deleteOption soft deletes resolved option`() {
        `when`(repo.findOptionByUuid("option-uuid-501")).thenReturn(option(id = 501L))

        assertTrue(service.deleteOption(tenantId, spaceId, "option-uuid-501"))

        verify(repo).softDeleteOption(eq(501L), isNull())
    }

    @Test
    fun `deleteOption throws when option belongs to foreign space`() {
        `when`(repo.findOptionByUuid("foreign-option")).thenReturn(option(id = 501L, spaceId = 999L))

        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_OPTION_NOT_FOUND) {
            service.deleteOption(tenantId, spaceId, "foreign-option")
        }
        verify(repo, never()).softDeleteOption(anyLong(), any())
    }

    // ================================ 角色权限（roleUuid 解析接缝） ================================

    @Test
    fun `upsertRolePermission fails closed when role resolution hook absent`() {
        `when`(repo.findByUuid("u1")).thenReturn(activeField(id = 100L, uuid = "u1"))

        assertErrorCode(ErrorCodeEnum.ROLE_NOT_FOUND) {
            service.upsertRolePermission(tenantId, spaceId, "u1", "role-uuid-1", visible = true, editable = false)
        }
        verify(permissionRepo, never()).upsert(anyPermission())
    }

    @Test
    fun `upsertRolePermission delegates to repository after role uuid resolution`() {
        val wired = object : AttributeServiceImpl(repo, permissionRepo, cascadePort) {
            override fun resolveRoleUuid(tenantId: Long, spaceId: Long, roleUuid: String): Long = 555L
        }
        `when`(repo.findByUuid("u1")).thenReturn(activeField(id = 100L, uuid = "u1"))
        `when`(permissionRepo.upsert(anyPermission())).thenReturn(1)

        assertTrue(wired.upsertRolePermission(tenantId, spaceId, "u1", "role-uuid-1", visible = true, editable = false))

        val captor = ArgumentCaptor.forClass(AttributeRolePermissionEntity::class.java)
        verify(permissionRepo).upsert(captor.capture() ?: AttributeRolePermissionEntity())
        val saved = captor.value
        assertEquals(tenantId, saved.tenantId)
        assertEquals(spaceId, saved.spaceId)
        assertEquals(100L, saved.fieldId)
        assertEquals(555L, saved.roleId)
        assertEquals(true, saved.visible)
        assertEquals(false, saved.editable)
    }

    @Test
    fun `deleteRolePermission delegates with resolved role id`() {
        val wired = object : AttributeServiceImpl(repo, permissionRepo, cascadePort) {
            override fun resolveRoleUuid(tenantId: Long, spaceId: Long, roleUuid: String): Long = 555L
        }
        `when`(repo.findByUuid("u1")).thenReturn(activeField(id = 100L, uuid = "u1"))
        `when`(permissionRepo.deleteByFieldAndRole(tenantId, spaceId, 100L, 555L)).thenReturn(1)

        assertTrue(wired.deleteRolePermission(tenantId, spaceId, "u1", "role-uuid-1"))

        verify(permissionRepo).deleteByFieldAndRole(tenantId, spaceId, 100L, 555L)
    }

    // ================================ validateSearchFields ================================

    @Test
    fun `validateSearchFields returns uuid to entity map for filterable fields`() {
        `when`(repo.findByUuid("u1")).thenReturn(activeField(id = 100L, uuid = "u1", filterable = true))

        val map = service.validateSearchFields(tenantId, spaceId, setOf("u1"))

        assertEquals(1, map.size)
        assertEquals(100L, map["u1"]?.id)
    }

    @Test
    fun `validateSearchFields rejects unknown or foreign space uuid`() {
        `when`(repo.findByUuid("u1")).thenReturn(activeField(id = 100L, uuid = "u1", filterable = true))
        `when`(repo.findByUuid("foreign")).thenReturn(activeField(id = 300L, uuid = "foreign", spaceId = 999L))

        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_NOT_FOUND) {
            service.validateSearchFields(tenantId, spaceId, setOf("missing"))
        }
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_NOT_FOUND) {
            service.validateSearchFields(tenantId, spaceId, setOf("foreign"))
        }
    }

    @Test
    fun `validateSearchFields rejects non filterable field`() {
        `when`(repo.findByUuid("u2")).thenReturn(activeField(id = 200L, uuid = "u2", filterable = false))

        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_NOT_FILTERABLE) {
            service.validateSearchFields(tenantId, spaceId, setOf("u2"))
        }
    }
}
