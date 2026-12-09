package net.uiam.core.service.attribute

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.ArgumentMatchers.anyLong
import org.mockito.ArgumentMatchers.anyString
import org.mockito.ArgumentMatchers.eq
import org.mockito.Mockito.`when`
import org.mockito.Mockito.any
import org.mockito.Mockito.inOrder
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.times
import org.mockito.Mockito.verify
import org.springframework.http.HttpStatus
import net.uiam.core.context.RequestContext
import net.uiam.metadata.attribute.domain.entity.AttributeEntity
import net.uiam.metadata.attribute.domain.entity.AttributeOptionEntity
import net.uiam.metadata.attribute.domain.entity.AttributeRolePermissionEntity
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.metadata.attribute.repository.AttributeRepository
import net.uiam.metadata.attribute.repository.AttributeRolePermissionRepository
import net.uiam.core.repository.MembershipRepository
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * 成员扩展属性值服务单测（纯 Mockito，不连库）。
 *
 * 覆盖 Task 12 契约：写门禁（不可见拒/不可编辑拒/空角色集继承默认）、
 * 先 merge 后 remove 顺序、仅删除跳过 merge、空文档跳过写、
 * 读侧选项翻译与孤儿值原样返回、enrichListValues 仅回填 list_visible、
 * validateRequiredOnCreate 必填缺失拒绝。
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
class MembershipAttributeValuesServiceImplTest {

    private val customFieldRepo: AttributeRepository = mock(AttributeRepository::class.java)
    private val permissionRepo: AttributeRolePermissionRepository =
        mock(AttributeRolePermissionRepository::class.java)
    private val membershipRepo: MembershipRepository = mock(MembershipRepository::class.java)
    private val validator: AttributeValueValidator = mock(AttributeValueValidator::class.java)
    private val service = MembershipAttributeValuesServiceImpl(
        attributeRepository = customFieldRepo,
        rolePermissionRepository = permissionRepo,
        membershipRepository = membershipRepo,
        validator = validator,
    )

    private val tenantId = 9L
    private val spaceId = 77L
    private val membershipId = 5L
    private val roleIds = listOf(7L)

    @BeforeEach
    fun setUp() {
        RequestContext.setTenantId(tenantId)
    }

    @AfterEach
    fun tearDown() {
        RequestContext.clear()
    }

    private fun field(
        id: Long = 100L,
        uuid: String = "field-uuid-$id",
        fieldKey: String = "k_$id",
        displayName: String = "显示名$id",
        valueType: String = "text",
        category: String = "custom",
        required: Boolean = false,
        listVisible: Boolean = false,
        spaceId: Long = this.spaceId,
        tenantId: Long = this.tenantId,
    ) = AttributeEntity(
        id = id,
        uuid = uuid,
        tenantId = tenantId,
        spaceId = spaceId,
        fieldKey = fieldKey,
        displayName = displayName,
        category = category,
        valueType = valueType,
        required = required,
        listVisible = listVisible,
    )

    private fun option(
        id: Long = 501L,
        fieldId: Long = 100L,
        uuid: String = "option-uuid-$id",
        optionValue: String = "v_$id",
        spaceId: Long = this.spaceId,
        tenantId: Long = this.tenantId,
    ) = AttributeOptionEntity(
        id = id,
        uuid = uuid,
        tenantId = tenantId,
        spaceId = spaceId,
        fieldId = fieldId,
        optionLabel = "选项$id",
        optionValue = optionValue,
    )

    private fun perm(
        fieldId: Long = 100L,
        visible: Boolean = true,
        editable: Boolean = true,
        roleId: Long = 7L,
    ) = AttributeRolePermissionEntity(
        tenantId = tenantId,
        spaceId = spaceId,
        fieldId = fieldId,
        roleId = roleId,
        visible = visible,
        editable = editable,
    )

    private fun membership(
        id: Long = membershipId,
        tenantId: Long = this.tenantId,
        spaceId: Long = this.spaceId,
    ) = MembershipEntity(id = id, tenantId = tenantId, spaceId = spaceId, username = "user$id")

    private fun assertErrorCode(errorCode: ErrorCodeEnum, block: () -> Unit): ProblemException {
        val exception = assertThrows(ProblemException::class.java, block)
        assertEquals(errorCode.problemCode, exception.code)
        return exception
    }

    // Mockito 的 any() 对 Kotlin 非空参数返回 null —— elvis 占位（Task 6 裁定，同 AttributeServiceImplTest）。
    private fun anyTokens(): List<String> = any() ?: emptyList()
    private fun anyIds(): Collection<Long> = any() ?: emptyList()

    // ================================ replaceFieldValues：角色门禁 ================================

    @Test
    fun `replaceFieldValues denies invisible field`() {
        `when`(customFieldRepo.findByUuid("field-uuid-100")).thenReturn(field())
        `when`(permissionRepo.listByFieldAndRoles(tenantId, spaceId, 100L, roleIds))
            .thenReturn(listOf(perm(visible = false, editable = true)))

        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_PERMISSION_DENIED) {
            service.replaceFieldValues(tenantId, spaceId, membershipId, mapOf("field-uuid-100" to "v"), roleIds)
        }
        verify(membershipRepo, never()).mergeExtensions(anyLong(), anyString())
        verify(membershipRepo, never()).removeExtensionKeys(anyLong(), anyTokens())
    }

    @Test
    fun `replaceFieldValues denies visible but not editable field`() {
        `when`(customFieldRepo.findByUuid("field-uuid-100")).thenReturn(field())
        `when`(permissionRepo.listByFieldAndRoles(tenantId, spaceId, 100L, roleIds))
            .thenReturn(listOf(perm(visible = true, editable = false)))

        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_NOT_EDITABLE) {
            service.replaceFieldValues(tenantId, spaceId, membershipId, mapOf("field-uuid-100" to "v"), roleIds)
        }
        verify(membershipRepo, never()).mergeExtensions(anyLong(), anyString())
    }

    @Test
    fun `replaceFieldValues with empty roleIds inherits default access and skips permission lookup`() {
        `when`(customFieldRepo.findByUuid("field-uuid-100")).thenReturn(field())
        `when`(validator.buildDocument(spaceId, mapOf("field-uuid-100" to "v")))
            .thenReturn(mapOf("f_100" to "v") to emptyList<String>())
        `when`(membershipRepo.mergeExtensions(eq(membershipId), anyString())).thenReturn(1)

        val affected = service.replaceFieldValues(
            tenantId, spaceId, membershipId, mapOf("field-uuid-100" to "v"), emptyList()
        )

        assertEquals(1, affected)
        verify(permissionRepo, never()).listByFieldAndRoles(anyLong(), anyLong(), anyLong(), anyIds())
        val jsonCaptor = ArgumentCaptor.forClass(String::class.java)
        verify(membershipRepo).mergeExtensions(eq(membershipId), jsonCaptor.capture() ?: "")
        assertTrue(jsonCaptor.value.contains("\"f_100\":\"v\""))
    }

    @Test
    fun `replaceFieldValues rejects field outside current tenant or space`() {
        `when`(customFieldRepo.findByUuid("foreign")).thenReturn(field(id = 300L, uuid = "foreign", spaceId = 999L))

        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_NOT_FOUND) {
            service.replaceFieldValues(tenantId, spaceId, membershipId, mapOf("foreign" to "v"), roleIds)
        }
        verify(membershipRepo, never()).mergeExtensions(anyLong(), anyString())
    }

    // ================================ replaceFieldValues：写顺序与跳过 ================================

    @Test
    fun `replaceFieldValues merges before removing and returns merge affected rows`() {
        `when`(customFieldRepo.findByUuid("field-uuid-100")).thenReturn(field())
        `when`(customFieldRepo.findByUuid("field-uuid-200")).thenReturn(field(id = 200L, uuid = "field-uuid-200"))
        `when`(permissionRepo.listByFieldAndRoles(tenantId, spaceId, 100L, roleIds)).thenReturn(emptyList())
        `when`(permissionRepo.listByFieldAndRoles(tenantId, spaceId, 200L, roleIds)).thenReturn(emptyList())
        `when`(validator.buildDocument(spaceId, mapOf("field-uuid-100" to "v", "field-uuid-200" to null)))
            .thenReturn(mapOf("f_100" to "v") to listOf("f_200"))
        `when`(membershipRepo.mergeExtensions(eq(membershipId), anyString())).thenReturn(1)

        val affected = service.replaceFieldValues(
            tenantId, spaceId, membershipId,
            mapOf("field-uuid-100" to "v", "field-uuid-200" to null), roleIds
        )

        assertEquals(1, affected)
        val inOrder = inOrder(membershipRepo)
        val jsonCaptor = ArgumentCaptor.forClass(String::class.java)
        inOrder.verify(membershipRepo).mergeExtensions(eq(membershipId), jsonCaptor.capture() ?: "")
        inOrder.verify(membershipRepo).removeExtensionKeys(membershipId, listOf("f_200"))
        assertTrue(jsonCaptor.value.contains("\"f_100\":\"v\""))
    }

    @Test
    fun `replaceFieldValues removal only triggers removeExtensionKeys and returns zero`() {
        `when`(customFieldRepo.findByUuid("field-uuid-100")).thenReturn(field())
        `when`(permissionRepo.listByFieldAndRoles(tenantId, spaceId, 100L, roleIds)).thenReturn(emptyList())
        `when`(validator.buildDocument(spaceId, mapOf("field-uuid-100" to null)))
            .thenReturn(emptyMap<String, Any>() to listOf("f_100"))

        val affected = service.replaceFieldValues(
            tenantId, spaceId, membershipId, mapOf("field-uuid-100" to null), roleIds
        )

        assertEquals(0, affected)
        verify(membershipRepo, never()).mergeExtensions(anyLong(), anyString())
        verify(membershipRepo).removeExtensionKeys(membershipId, listOf("f_100"))
    }

    @Test
    fun `replaceFieldValues skips both writes when nothing to merge or remove`() {
        `when`(validator.buildDocument(spaceId, emptyMap())).thenReturn(emptyMap<String, Any>() to emptyList<String>())

        val affected = service.replaceFieldValues(tenantId, spaceId, membershipId, emptyMap(), roleIds)

        assertEquals(0, affected)
        verify(membershipRepo, never()).mergeExtensions(anyLong(), anyString())
        verify(membershipRepo, never()).removeExtensionKeys(anyLong(), anyTokens())
    }

    @Test
    fun `replaceFieldValues propagates validator value errors`() {
        `when`(customFieldRepo.findByUuid("field-uuid-100")).thenReturn(field())
        `when`(permissionRepo.listByFieldAndRoles(tenantId, spaceId, 100L, roleIds)).thenReturn(emptyList())
        `when`(validator.buildDocument(spaceId, mapOf("field-uuid-100" to "bad")))
            .thenThrow(
                ProblemException(ErrorCodeEnum.ATTRIBUTE_VALUE_INVALID.problemCode, "值不合法")
            )

        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_VALUE_INVALID) {
            service.replaceFieldValues(tenantId, spaceId, membershipId, mapOf("field-uuid-100" to "bad"), roleIds)
        }
        verify(membershipRepo, never()).mergeExtensions(anyLong(), anyString())
    }

    // ================================ getFieldValues：读侧翻译 ================================

    @Test
    fun `getFieldValues translates select and multiselect storage to option uuids`() {
        `when`(customFieldRepo.listBySpace(tenantId, spaceId)).thenReturn(
            listOf(
                field(id = 100L, uuid = "u-select", valueType = "select"),
                field(id = 200L, uuid = "u-multi", valueType = "multiselect"),
                field(id = 300L, uuid = "u-text", valueType = "text"),
            )
        )
        `when`(permissionRepo.listByFieldAndRoles(tenantId, spaceId, 100L, roleIds)).thenReturn(emptyList())
        `when`(permissionRepo.listByFieldAndRoles(tenantId, spaceId, 200L, roleIds)).thenReturn(emptyList())
        `when`(permissionRepo.listByFieldAndRoles(tenantId, spaceId, 300L, roleIds)).thenReturn(emptyList())
        `when`(membershipRepo.listExtensionsByIds(listOf(membershipId))).thenReturn(
            mapOf(membershipId to """{"f_100":"v_501","f_200":["v_501","v_502"],"f_300":"plain"}""")
        )
        `when`(customFieldRepo.listOptionsByFieldIds(listOf(100L, 200L))).thenReturn(
            mapOf(
                100L to listOf(option(id = 501L, fieldId = 100L)),
                200L to listOf(option(id = 501L, fieldId = 200L), option(id = 502L, fieldId = 200L)),
            )
        )

        val values = service.getFieldValues(membership(), roleIds)

        assertEquals(3, values.size)
        val select = values.first { it.fieldUuid == "u-select" }
        assertEquals("v_501", select.value)
        assertEquals("option-uuid-501", select.optionUuid)
        val multi = values.first { it.fieldUuid == "u-multi" }
        assertEquals(listOf("v_501", "v_502"), multi.value)
        assertEquals(listOf("option-uuid-501", "option-uuid-502"), multi.optionUuids)
        val text = values.first { it.fieldUuid == "u-text" }
        assertEquals("plain", text.value)
        assertNull(text.optionUuid)
        assertNull(text.optionUuids)
    }

    @Test
    fun `getFieldValues returns orphan select value as-is with null option uuid`() {
        `when`(customFieldRepo.listBySpace(tenantId, spaceId)).thenReturn(
            listOf(field(id = 100L, uuid = "u-select", valueType = "select"))
        )
        `when`(permissionRepo.listByFieldAndRoles(tenantId, spaceId, 100L, roleIds)).thenReturn(emptyList())
        // 存储值 v_orphan 在活行选项中翻译不到（选项已软删）
        `when`(membershipRepo.listExtensionsByIds(listOf(membershipId))).thenReturn(
            mapOf(membershipId to """{"f_100":"v_orphan"}""")
        )
        `when`(customFieldRepo.listOptionsByFieldIds(listOf(100L))).thenReturn(
            mapOf(100L to listOf(option(id = 501L, fieldId = 100L, optionValue = "v_501")))
        )

        val values = service.getFieldValues(membership(), roleIds)

        assertEquals(1, values.size)
        assertEquals("v_orphan", values[0].value)
        assertNull(values[0].optionUuid)
    }

    @Test
    fun `getFieldValues hides fields invisible to current roles`() {
        `when`(customFieldRepo.listBySpace(tenantId, spaceId)).thenReturn(
            listOf(field(id = 100L, uuid = "u1"), field(id = 200L, uuid = "u2"))
        )
        `when`(permissionRepo.listByFieldAndRoles(tenantId, spaceId, 100L, roleIds))
            .thenReturn(listOf(perm(fieldId = 100L, visible = false)))
        `when`(permissionRepo.listByFieldAndRoles(tenantId, spaceId, 200L, roleIds)).thenReturn(emptyList())
        `when`(membershipRepo.listExtensionsByIds(listOf(membershipId))).thenReturn(
            mapOf(membershipId to """{"f_100":"hidden","f_200":"shown"}""")
        )

        val values = service.getFieldValues(membership(), roleIds)

        assertEquals(listOf("u2"), values.map { it.fieldUuid })
    }

    // ================================ enrichListValues：仅 list_visible ================================

    @Test
    fun `enrichListValues only returns list visible fields and batches reads`() {
        `when`(customFieldRepo.listBySpace(tenantId, spaceId)).thenReturn(
            listOf(
                field(id = 100L, uuid = "u-list", valueType = "select", listVisible = true),
                field(id = 200L, uuid = "u-hidden", listVisible = false),
            )
        )
        `when`(membershipRepo.listExtensionsByIds(listOf(5L, 6L))).thenReturn(
            mapOf(
                5L to """{"f_100":"v_501","f_200":"no"}""",
                6L to "{}",
            )
        )
        `when`(customFieldRepo.listOptionsByFieldIds(listOf(100L))).thenReturn(
            mapOf(100L to listOf(option(id = 501L, fieldId = 100L)))
        )

        val result = service.enrichListValues(listOf(membership(id = 5L), membership(id = 6L)))

        assertEquals(setOf(5L, 6L), result.keys)
        assertEquals(1, result[5L]!!.size)
        assertEquals("u-list", result[5L]!![0].fieldUuid)
        assertEquals("option-uuid-501", result[5L]!![0].optionUuid)
        // list_visible=false 的字段不回填；无值成员为空列表
        assertTrue(result[6L]!!.isEmpty())
        // 批量读：不逐行 N+1
        verify(membershipRepo, times(1)).listExtensionsByIds(anyIds())
        verify(customFieldRepo, times(1)).listOptionsByFieldIds(anyIds())
        verify(customFieldRepo, times(1)).listBySpace(tenantId, spaceId)
    }

    @Test
    fun `enrichListValues returns empty map for empty input`() {
        assertTrue(service.enrichListValues(emptyList()).isEmpty())
        verify(membershipRepo, never()).listExtensionsByIds(anyIds())
    }

    // ================================ validateRequiredOnCreate ================================

    @Test
    fun `validateRequiredOnCreate rejects missing required field`() {
        `when`(customFieldRepo.listBySpace(tenantId, spaceId)).thenReturn(
            listOf(field(id = 100L, uuid = "u-required", required = true))
        )

        val exception = assertErrorCode(ErrorCodeEnum.ATTRIBUTE_VALUE_INVALID) {
            service.validateRequiredOnCreate(spaceId, mapOf("other" to "v"))
        }
        assertTrue(exception.message?.contains("显示名100") == true)
    }

    @Test
    fun `validateRequiredOnCreate rejects removal-form values for required field`() {
        `when`(customFieldRepo.listBySpace(tenantId, spaceId)).thenReturn(
            listOf(field(id = 100L, uuid = "u-required", required = true))
        )

        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_VALUE_INVALID) {
            service.validateRequiredOnCreate(spaceId, mapOf("u-required" to null))
        }
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_VALUE_INVALID) {
            service.validateRequiredOnCreate(spaceId, mapOf("u-required" to ""))
        }
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_VALUE_INVALID) {
            service.validateRequiredOnCreate(spaceId, mapOf("u-required" to emptyList<String>()))
        }
    }

    @Test
    fun `validateRequiredOnCreate passes when required values provided`() {
        `when`(customFieldRepo.listBySpace(tenantId, spaceId)).thenReturn(
            listOf(
                field(id = 100L, uuid = "u-required", required = true),
                field(id = 200L, uuid = "u-optional"),
            )
        )

        service.validateRequiredOnCreate(spaceId, mapOf("u-required" to "v"))
        // 无异常即通过
    }
}
