package net.uiam.core.service.attribute

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import net.uiam.metadata.attribute.domain.entity.AttributeEntity
import net.uiam.metadata.attribute.domain.entity.AttributeOptionEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.metadata.attribute.repository.AttributeRepository
import tech.zhenbei.unilibs.rest.problem.ProblemException
import java.math.BigDecimal

/**
 * 扩展属性值校验器单测（纯 Mockito，不连库）。
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
class AttributeValueValidatorTest {

    private val repo: AttributeRepository = mock(AttributeRepository::class.java)
    private val validator = AttributeValueValidator(repo)

    private val spaceId = 77L

    private fun field(
        type: String,
        category: String = "custom",
        id: Long = 100L,
        uuid: String = "field-uuid-100",
        spaceId: Long = this.spaceId,
    ) = AttributeEntity(
        id = id,
        uuid = uuid,
        tenantId = 9L,
        spaceId = spaceId,
        fieldKey = "k",
        displayName = "d",
        category = category,
        valueType = type,
    )

    private fun option(id: Long, uuid: String?, optionValue: String) = AttributeOptionEntity(
        id = id,
        uuid = uuid,
        fieldId = 100L,
        optionValue = optionValue,
        optionLabel = optionValue.uppercase(),
    )

    private fun stubOptions(vararg options: AttributeOptionEntity) {
        `when`(repo.listOptionsByFieldId(100L)).thenReturn(options.toList())
    }

    private fun assertErrorCode(errorCode: ErrorCodeEnum, block: () -> Unit): ProblemException {
        val exception = assertThrows(ProblemException::class.java, block)
        assertEquals(errorCode.problemCode, exception.code)
        return exception
    }

    // ================================ TEXT ================================

    @Test
    fun `text accepts string within limit`() {
        assertEquals("hello", validator.validateValue(field("text"), "hello"))
    }

    @Test
    fun `text rejects over 2000 chars`() {
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_VALUE_INVALID) {
            validator.validateValue(field("text"), "x".repeat(2001))
        }
    }

    @Test
    fun `text rejects non string value`() {
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_VALUE_INVALID) {
            validator.validateValue(field("text"), 42)
        }
    }

    // ================================ NUMBER ================================

    @Test
    fun `number normalizes numeric string to bigdecimal`() {
        assertEquals(BigDecimal("50000.5"), validator.validateValue(field("number"), "50000.5"))
    }

    @Test
    fun `number normalizes number instance to bigdecimal`() {
        assertEquals(BigDecimal("42"), validator.validateValue(field("number"), 42L))
        assertEquals(BigDecimal("0.1"), validator.validateValue(field("number"), 0.1))
    }

    @Test
    fun `number rejects non numeric input`() {
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_VALUE_INVALID) {
            validator.validateValue(field("number"), "abc")
        }
    }

    // ================================ DATE ================================

    @Test
    fun `date must be iso yyyy-mm-dd`() {
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_VALUE_INVALID) {
            validator.validateValue(field("date"), "2026/08/01")
        }
        assertEquals("2026-08-01", validator.validateValue(field("date"), "2026-08-01"))
    }

    @Test
    fun `date rejects non string value`() {
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_VALUE_INVALID) {
            validator.validateValue(field("date"), 20260801)
        }
    }

    // ================================ SELECT ================================

    @Test
    fun `select translates option uuid to option value`() {
        stubOptions(
            option(1L, "opt-uuid-1", "vip"),
            option(2L, "opt-uuid-2", "svip"),
        )
        assertEquals("svip", validator.validateValue(field("select"), "opt-uuid-2"))
    }

    @Test
    fun `select rejects unknown option uuid`() {
        stubOptions(option(1L, "opt-uuid-1", "vip"))
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_VALUE_INVALID) {
            validator.validateValue(field("select"), "opt-uuid-missing")
        }
    }

    // ================================ MULTISELECT ================================

    @Test
    fun `multiselect translates uuids deduping and preserving order`() {
        stubOptions(
            option(1L, "opt-uuid-1", "vip"),
            option(2L, "opt-uuid-2", "svip"),
            option(3L, "opt-uuid-3", "gold"),
        )
        val value = validator.validateValue(
            field("multiselect"),
            listOf("opt-uuid-2", "opt-uuid-1", "opt-uuid-2", "opt-uuid-3"),
        )
        assertEquals(listOf("svip", "vip", "gold"), value)
    }

    @Test
    fun `multiselect rejects non list value`() {
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_VALUE_INVALID) {
            validator.validateValue(field("multiselect"), "opt-uuid-1")
        }
    }

    @Test
    fun `multiselect rejects list containing unknown uuid`() {
        stubOptions(option(1L, "opt-uuid-1", "vip"))
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_VALUE_INVALID) {
            validator.validateValue(field("multiselect"), listOf("opt-uuid-1", "nope"))
        }
    }

    // ================================ LABEL ================================

    @Test
    fun `label field with multiselect type behaves as multiselect`() {
        stubOptions(
            option(1L, "opt-uuid-1", "vip"),
            option(2L, "opt-uuid-2", "svip"),
        )
        val value = validator.validateValue(
            field("multiselect", category = "label"),
            listOf("opt-uuid-2", "opt-uuid-2", "opt-uuid-1"),
        )
        assertEquals(listOf("svip", "vip"), value)
    }

    @Test
    fun `label field with non multiselect type is rejected`() {
        val exception = assertErrorCode(ErrorCodeEnum.ATTRIBUTE_VALUE_INVALID) {
            validator.validateValue(field("text", category = "label"), "hello")
        }
        assertTrue(exception.message!!.contains("multi-select"))
    }

    // ================================ 未知类型 ================================

    @Test
    fun `unknown value type is rejected`() {
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_VALUE_INVALID) {
            validator.validateValue(field("boolean"), true)
        }
    }

    // ================================ buildDocument ================================

    @Test
    fun `buildDocument translates valid values into token keyed document`() {
        `when`(repo.findByUuid("uuid-text")).thenReturn(field("text", id = 101L, uuid = "uuid-text"))
        `when`(repo.findByUuid("uuid-number")).thenReturn(field("number", id = 102L, uuid = "uuid-number"))
        stubOptionsFor(201L, option(1L, "opt-uuid-1", "vip"))
        `when`(repo.findByUuid("uuid-select")).thenReturn(field("select", id = 201L, uuid = "uuid-select"))

        val (document, removalTokens) = validator.buildDocument(
            spaceId,
            mapOf(
                "uuid-text" to "hello",
                "uuid-number" to "50000.5",
                "uuid-select" to "opt-uuid-1",
            ),
        )

        assertEquals(mapOf("f_101" to "hello", "f_102" to BigDecimal("50000.5"), "f_201" to "vip"), document)
        assertTrue(removalTokens.isEmpty())
    }

    @Test
    fun `buildDocument collects null empty string and empty list as removal tokens`() {
        `when`(repo.findByUuid("uuid-text")).thenReturn(field("text", id = 101L, uuid = "uuid-text"))
        `when`(repo.findByUuid("uuid-select")).thenReturn(field("select", id = 201L, uuid = "uuid-select"))
        `when`(repo.findByUuid("uuid-multi")).thenReturn(field("multiselect", id = 202L, uuid = "uuid-multi"))

        val (document, removalTokens) = validator.buildDocument(
            spaceId,
            mapOf(
                "uuid-text" to null,
                "uuid-select" to "",
                "uuid-multi" to emptyList<String>(),
            ),
        )

        assertTrue(document.isEmpty())
        assertEquals(listOf("f_101", "f_201", "f_202"), removalTokens)
    }

    @Test
    fun `buildDocument rejects unknown field uuid`() {
        `when`(repo.findByUuid("ghost")).thenReturn(null)
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_NOT_FOUND) {
            validator.buildDocument(spaceId, mapOf("ghost" to "value"))
        }
    }

    @Test
    fun `buildDocument rejects field belonging to another space`() {
        `when`(repo.findByUuid("uuid-foreign")).thenReturn(field("text", id = 101L, uuid = "uuid-foreign", spaceId = 999L))
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_NOT_FOUND) {
            validator.buildDocument(spaceId, mapOf("uuid-foreign" to "hello"))
        }
    }

    // ================================ token helpers ================================

    @Test
    fun `token and isToken contract`() {
        assertEquals("f_123", AttributeValueValidator.token(123L))
        assertTrue(AttributeValueValidator.isToken("f_0"))
        assertTrue(AttributeValueValidator.isToken("f_9223372036854775807"))
        assertFalse(AttributeValueValidator.isToken("f_"))
        assertFalse(AttributeValueValidator.isToken("f_-1"))
        assertFalse(AttributeValueValidator.isToken("f_1a"))
        assertFalse(AttributeValueValidator.isToken("F_1"))
        assertFalse(AttributeValueValidator.isToken("gf_1"))
        assertFalse(AttributeValueValidator.isToken("field_1"))
    }

    /** 为指定 fieldId 打选项桩（buildDocument 用例里字段 id 与默认 100L 不同）。 */
    private fun stubOptionsFor(fieldId: Long, vararg options: AttributeOptionEntity) {
        `when`(repo.listOptionsByFieldId(fieldId)).thenReturn(options.map { it.copy(fieldId = fieldId) })
    }
}
