package net.uiam.core.service.attribute

import org.jooq.DSLContext
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.ArgumentMatchers.any
import org.mockito.ArgumentMatchers.anyLong
import org.mockito.ArgumentMatchers.anyString
import org.mockito.ArgumentMatchers.eq
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.times
import org.mockito.Mockito.verify
import org.mockito.Mockito.verifyNoInteractions
import org.mockito.Mockito.`when`
import org.springframework.boot.ApplicationArguments
import net.uiam.metadata.attribute.domain.entity.AttributeEntity
import net.uiam.metadata.attribute.domain.entity.AttributeOptionEntity
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.metadata.attribute.domain.enums.AttributeCategoryEnum
import net.uiam.metadata.attribute.domain.enums.AttributeSourceEnum
import net.uiam.metadata.attribute.domain.enums.AttributeValueTypeEnum
import net.uiam.metadata.attribute.repository.AttributeRepository
import net.uiam.core.repository.MembershipRepository
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import java.time.Instant

/**
 * 标签迁移 runner 单测（jOOQ 直读经子类覆写注入桩数据，仓储走 plain Mockito，不连库）。
 *
 * 覆盖：existingField 已存在跳过建字段但补增量、首次迁移 insert 字段/选项/逐 membership
 * merge（完整并集文档）、单空间异常 warn 吞掉不阻断其余空间、无 tags 空间零写。
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
class TagToAttributeMigrationRunnerTest {

    private val attributeRepository: AttributeRepository = mock(AttributeRepository::class.java)
    private val membershipRepository: MembershipRepository = mock(MembershipRepository::class.java)
    private val dsl: DSLContext = mock(DSLContext::class.java)
    private val args: ApplicationArguments = mock(ApplicationArguments::class.java)

    private val tenantId = 9L
    private val spaceId = 77L

    /**
     * 桩 runner：覆写三个 jOOQ 直读 open 成员注入固定数据，记录 readTags 调用以验证
     * "全部空间都被尝试"。
     */
    private class StubbedRunner(
        private val spaces: List<Pair<Long, Long>>,
        private val tagsBySpace: Map<Pair<Long, Long>, List<TagRow>>,
        private val relationsByTenant: Map<Long, List<TagRelationRow>> = emptyMap(),
        private val tagsErrorSpaces: Set<Pair<Long, Long>> = emptySet(),
        attributeRepository: AttributeRepository,
        membershipRepository: MembershipRepository,
        dsl: DSLContext,
    ) : TagToAttributeMigrationRunner(
        dsl = dsl,
        snowflakeIdGenerator = SnowflakeIdGenerator(workerId = 1, epoch = Instant.parse("2026-01-01T00:00:00Z")),
        attributeRepository = attributeRepository,
        membershipRepository = membershipRepository,
    ) {
        val readTagsCalls = mutableListOf<Pair<Long, Long>>()

        override fun listTagSpaces(): List<Pair<Long, Long>> = spaces

        override fun readTags(tenantId: Long, spaceId: Long): List<TagRow> {
            readTagsCalls += tenantId to spaceId
            if ((tenantId to spaceId) in tagsErrorSpaces) {
                throw IllegalStateException("stub boom for tenant=$tenantId space=$spaceId")
            }
            return tagsBySpace[tenantId to spaceId].orEmpty()
        }

        override fun readRelations(tenantId: Long): List<TagRelationRow> = relationsByTenant[tenantId].orEmpty()
    }

    private fun existingField(id: Long = 900L) = AttributeEntity(
        id = id,
        tenantId = tenantId,
        spaceId = spaceId,
        fieldKey = TagMigrationPlanner.MIGRATED_FIELD_KEY,
        category = AttributeCategoryEnum.LABEL.code,
        valueType = AttributeValueTypeEnum.MULTISELECT.code,
        source = AttributeSourceEnum.TAG_MIGRATION.code,
    )

    private fun membership(id: Long, identityId: Long, tenantId: Long, spaceId: Long) = MembershipEntity(
        id = id,
        tenantId = tenantId,
        spaceId = spaceId,
        identityId = identityId,
    )

    // ================================ 用例 1：增量（字段已存在） ================================

    @Test
    fun `existing field skips field insert but processes incremental options and merges`() {
        val tags = listOf(
            TagRow(id = 1, uuid = "uuid-a", name = "tag-1", color = null),
            TagRow(id = 3, uuid = "uuid-c", name = "tag-3", color = "#00ff00"),
        )
        val relations = listOf(
            TagRelationRow(tagId = 1, targetType = "membership", targetId = 100), // 老值：已迁移
            TagRelationRow(tagId = 3, targetType = "membership", targetId = 100), // 新 tag：增量
        )
        val runner = StubbedRunner(
            spaces = listOf(tenantId to spaceId),
            tagsBySpace = mapOf((tenantId to spaceId) to tags),
            relationsByTenant = mapOf(tenantId to relations),
            attributeRepository = attributeRepository,
            membershipRepository = membershipRepository,
            dsl = dsl,
        )
        `when`(attributeRepository.findByFieldKey(tenantId, spaceId, TagMigrationPlanner.MIGRATED_FIELD_KEY))
            .thenReturn(existingField())
        `when`(attributeRepository.listOptionsByFieldId(900L)).thenReturn(
            listOf(AttributeOptionEntity(id = 1L, fieldId = 900L, optionValue = "uuid-a", optionLabel = "tag-1")),
        )

        runner.run(args)

        // 不建字段（Mockito any()/capture() 对 Kotlin 非空参数返回 null —— elvis 占位，Task 6 裁定同款）
        verify(attributeRepository, never()).insert(any() ?: AttributeEntity())
        // 只补新选项
        val optionCaptor = ArgumentCaptor.forClass(AttributeOptionEntity::class.java)
        verify(attributeRepository, times(1)).insertOption(optionCaptor.capture() ?: AttributeOptionEntity())
        assertEquals("uuid-c", optionCaptor.value.optionValue)
        assertEquals(900L, optionCaptor.value.fieldId)
        // 只 merge 被新值触碰的 membership，文档为完整并集（老值带回）
        val mergeCaptor = ArgumentCaptor.forClass(String::class.java)
        verify(membershipRepository, times(1)).mergeExtensions(eq(100L), mergeCaptor.capture() ?: "")
        assertEquals("""{"f_900":["uuid-a","uuid-c"]}""", mergeCaptor.value)
    }

    // ================================ 用例 2：首次迁移 ================================

    @Test
    fun `fresh migration inserts field once, options per tag and merges union doc per membership`() {
        val tags = listOf(
            TagRow(id = 1, uuid = "uuid-a", name = "tag-1", color = null),
            TagRow(id = 2, uuid = "uuid-b", name = "tag-2", color = null),
        )
        val relations = listOf(
            TagRelationRow(tagId = 1, targetType = "membership", targetId = 100),
            TagRelationRow(tagId = 2, targetType = "membership", targetId = 100),
            TagRelationRow(tagId = 1, targetType = "identity", targetId = 500),
        )
        val runner = StubbedRunner(
            spaces = listOf(tenantId to spaceId),
            tagsBySpace = mapOf((tenantId to spaceId) to tags),
            relationsByTenant = mapOf(tenantId to relations),
            attributeRepository = attributeRepository,
            membershipRepository = membershipRepository,
            dsl = dsl,
        )
        `when`(attributeRepository.findByFieldKey(tenantId, spaceId, TagMigrationPlanner.MIGRATED_FIELD_KEY))
            .thenReturn(null)
        // identity 500 在同租户同空间有两个活 membership；跨空间行必须被过滤掉
        `when`(membershipRepository.listMembershipsByIdentity(500L)).thenReturn(
            listOf(
                membership(201, 500, tenantId, spaceId),
                membership(202, 500, tenantId, spaceId),
                membership(999, 500, tenantId, 888), // 其它空间
            ),
        )

        runner.run(args)

        // 建字段一次（实体带预生成 id + LABEL 配置）
        val fieldCaptor = ArgumentCaptor.forClass(AttributeEntity::class.java)
        verify(attributeRepository, times(1)).insert(fieldCaptor.capture() ?: AttributeEntity())
        val field = fieldCaptor.value
        assertEquals(TagMigrationPlanner.MIGRATED_FIELD_KEY, field.fieldKey)
        assertEquals(AttributeCategoryEnum.LABEL.code, field.category)
        assertEquals(AttributeValueTypeEnum.MULTISELECT.code, field.valueType)
        val fieldId = field.id

        // 两个 tag 各插一个选项，外键 = 预生成字段 id
        val optionCaptor = ArgumentCaptor.forClass(AttributeOptionEntity::class.java)
        verify(attributeRepository, times(2)).insertOption(optionCaptor.capture() ?: AttributeOptionEntity())
        assertEquals(listOf("uuid-a", "uuid-b"), optionCaptor.allValues.map { it.optionValue })
        optionCaptor.allValues.forEach { assertEquals(fieldId, it.fieldId) }

        // 逐 membership merge；文档 key 用 f_<fieldId>，100 为两 tag 完整并集
        val mergeCaptor = ArgumentCaptor.forClass(String::class.java)
        verify(membershipRepository, times(3)).mergeExtensions(anyLong(), mergeCaptor.capture() ?: "")
        val expectedToken = "f_$fieldId"
        assertEquals(
            """{"$expectedToken":["uuid-a","uuid-b"]}""",
            mergeCaptor.allValues[0],
        )
        assertEquals(
            setOf("""{"$expectedToken":["uuid-a"]}""", """{"$expectedToken":["uuid-a","uuid-b"]}"""),
            mergeCaptor.allValues.toSet(),
        )
        // 跨空间 membership 999 不被触碰
        verify(membershipRepository, never()).mergeExtensions(eq(999L), anyString())
    }

    // ================================ 用例 3：单空间异常不阻断 ================================

    @Test
    fun `space failure is swallowed and remaining spaces still migrate`() {
        val tags = listOf(TagRow(id = 1, uuid = "uuid-a", name = "tag-1", color = null))
        val relations = listOf(TagRelationRow(tagId = 1, targetType = "membership", targetId = 100))
        val runner = StubbedRunner(
            spaces = listOf(tenantId to spaceId, 8L to 88L),
            tagsBySpace = mapOf(
                (tenantId to spaceId) to tags, // 该空间读 tags 即抛
                (8L to 88L) to tags,
            ),
            relationsByTenant = mapOf(tenantId to relations, 8L to relations),
            tagsErrorSpaces = setOf(tenantId to spaceId),
            attributeRepository = attributeRepository,
            membershipRepository = membershipRepository,
            dsl = dsl,
        )
        `when`(attributeRepository.findByFieldKey(anyLong(), anyLong(), anyString())).thenReturn(null)

        runner.run(args) // 不应抛出

        // 两个空间都被尝试
        assertEquals(listOf(tenantId to spaceId, 8L to 88L), runner.readTagsCalls)
        // 失败空间零写、成功空间照常迁移（字段 + 选项 + merge）
        verify(attributeRepository, times(1)).insert(any() ?: AttributeEntity())
        verify(attributeRepository, times(1)).insertOption(any() ?: AttributeOptionEntity())
        verify(membershipRepository, times(1)).mergeExtensions(eq(100L), anyString())
    }

    // ================================ 用例 4：无 tags 空间零写 ================================

    @Test
    fun `space without tags is skipped with zero writes`() {
        val runner = StubbedRunner(
            spaces = listOf(tenantId to spaceId),
            tagsBySpace = emptyMap(),
            attributeRepository = attributeRepository,
            membershipRepository = membershipRepository,
            dsl = dsl,
        )

        runner.run(args)

        assertEquals(listOf(tenantId to spaceId), runner.readTagsCalls)
        verifyNoInteractions(attributeRepository)
        verifyNoInteractions(membershipRepository)
    }
}
