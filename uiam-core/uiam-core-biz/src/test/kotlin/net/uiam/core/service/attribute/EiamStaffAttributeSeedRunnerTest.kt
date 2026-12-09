package net.uiam.core.service.attribute

import org.jooq.DSLContext
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.ArgumentMatchers.any
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.times
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.springframework.boot.ApplicationArguments
import net.uiam.metadata.attribute.domain.entity.AttributeEntity
import net.uiam.metadata.attribute.domain.enums.AttributeSourceEnum
import net.uiam.metadata.attribute.repository.AttributeRepository

/**
 * eiam 员工档案属性种子 runner 单测（jOOQ 直读经子类覆写注入桩空间，仓储走 plain Mockito）。
 *
 * 覆盖：缺失字段补种（五个 BUILTIN text 字段）、既有字段幂等零写、多空间逐个补种、
 * 无 eiam 空间零写、单空间失败不阻断其余空间。
 *
 * @author UIAM Team
 * @since 2026-10-16
 */
class EiamStaffAttributeSeedRunnerTest {

    private val attributeRepository: AttributeRepository = mock(AttributeRepository::class.java)
    private val dsl: DSLContext = mock(DSLContext::class.java)
    private val args: ApplicationArguments = mock(ApplicationArguments::class.java)

    private val tenantId = 9L
    private val spaceId = 77L

    /** 桩 runner：覆写 jOOQ 直读注入固定空间。 */
    private open class StubRunner(
        dsl: DSLContext,
        repository: AttributeRepository,
        private val spaces: List<Pair<Long, Long>>,
        private val failOn: Long? = null,
    ) : EiamStaffAttributeSeedRunner(dsl, repository) {
        val attempted = mutableListOf<Long>()

        override fun listEiamSpaces(): List<Pair<Long, Long>> = spaces

        override fun seedSpace(tenantId: Long, spaceId: Long): Int {
            attempted.add(spaceId)
            if (spaceId == failOn) {
                throw IllegalStateException("stub boom for space=$spaceId")
            }
            return super.seedSpace(tenantId, spaceId)
        }
    }

    @Test
    fun seedsFiveBuiltinTextFieldsForMissingSpace() {
        for (key in EiamStaffAttributeSeedRunner(dsl, attributeRepository).staffFields) {
            `when`(attributeRepository.findByFieldKey(tenantId, spaceId, key.first)).thenReturn(null)
        }
        val runner = StubRunner(dsl, attributeRepository, listOf(tenantId to spaceId))

        runner.run(args)

        val captor = ArgumentCaptor.forClass(AttributeEntity::class.java)
        verify(attributeRepository, times(5)).insert(captor.capture() ?: AttributeEntity())
        val rows = captor.allValues
        assertEquals(listOf("staff_sn", "work_no", "position", "remark", "avatar_url"), rows.map { it.fieldKey })
        rows.forEach { field ->
            assertEquals("text", field.valueType)
            assertEquals(AttributeSourceEnum.BUILTIN.code, field.source)
            assertEquals(tenantId, field.tenantId)
            assertEquals(spaceId, field.spaceId)
        }
    }

    @Test
    fun existingFieldsAreSkippedIdempotently() {
        for (key in EiamStaffAttributeSeedRunner(dsl, attributeRepository).staffFields) {
            `when`(attributeRepository.findByFieldKey(tenantId, spaceId, key.first))
                .thenAnswer { inv -> AttributeEntity(fieldKey = inv.getArgument(2)) }
        }
        val runner = StubRunner(dsl, attributeRepository, listOf(tenantId to spaceId))

        runner.run(args)

        verify(attributeRepository, never()).insert(any() ?: AttributeEntity())
    }

    @Test
    fun spaceFailureDoesNotBlockOtherSpaces() {
        val other = 88L
        for (key in EiamStaffAttributeSeedRunner(dsl, attributeRepository).staffFields) {
            `when`(attributeRepository.findByFieldKey(tenantId, spaceId, key.first)).thenReturn(null)
            `when`(attributeRepository.findByFieldKey(tenantId, other, key.first)).thenReturn(null)
        }
        val runner = StubRunner(
            dsl, attributeRepository,
            listOf(tenantId to spaceId, tenantId to other),
            failOn = spaceId,
        )

        runner.run(args)

        assertEquals(listOf(spaceId, other), runner.attempted)
        // 失败空间零插入，健康空间补种 5 个
        verify(attributeRepository, times(5)).insert(any() ?: AttributeEntity())
    }

    @Test
    fun noEiamSpacesMeansZeroWrites() {
        val runner = StubRunner(dsl, attributeRepository, emptyList())

        runner.run(args)

        verify(attributeRepository, never()).insert(any() ?: AttributeEntity())
    }

    @Test
    fun staffFieldsMatchExternalStaffProfileShape() {
        // 契约锚定：五字段对齐 acme StaffProfile（staffSn/workNo/position/remark/avatarUrl）
        val runner = StubRunner(dsl, attributeRepository, emptyList())
        assertEquals(
            listOf("staff_sn", "work_no", "position", "remark", "avatar_url"),
            runner.staffFields.map { it.first },
        )
        assertTrue(runner.staffFields.all { it.second.isNotBlank() })
    }
}
