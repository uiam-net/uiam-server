package net.uiam.core.service.attribute

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.fail
import net.uiam.metadata.attribute.domain.entity.AttributeEntity
import net.uiam.metadata.attribute.domain.enums.AttributeCategoryEnum
import net.uiam.metadata.attribute.domain.enums.AttributeSourceEnum
import net.uiam.metadata.attribute.domain.enums.AttributeValueTypeEnum

/**
 * 标签迁移规划器单测（纯函数，不连库）。
 *
 * 覆盖：幂等跳过（existingField 非空 → labelField=null）、membership/identity 两类目标展开、
 * 同一 membership 多 tag 数组并集去重、color/uuid 传递、增量补 relations（仅新 tag 生成
 * option，仅被新值触碰的 membership 产出 merge，merge 文档为完整并集）、未知 targetType
 * 忽略、optionValue 回退 tag_id。
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
class TagMigrationPlannerTest {

    private val tenantId = 9L
    private val spaceId = 77L

    private val newFieldId = 901L

    private fun tag(
        id: Long,
        uuid: String? = "uuid-$id",
        name: String = "tag-$id",
        color: String? = "#ff0000",
    ) = TagRow(id = id, uuid = uuid, name = name, color = color)

    private fun relation(tagId: Long, targetType: String, targetId: Long) =
        TagRelationRow(tagId = tagId, targetType = targetType, targetId = targetId)

    private fun existingField(id: Long = 900L) = AttributeEntity(
        id = id,
        tenantId = tenantId,
        spaceId = spaceId,
        fieldKey = TagMigrationPlanner.MIGRATED_FIELD_KEY,
        displayName = TagMigrationPlanner.MIGRATED_FIELD_DISPLAY_NAME,
        category = AttributeCategoryEnum.LABEL.code,
        valueType = AttributeValueTypeEnum.MULTISELECT.code,
        source = AttributeSourceEnum.TAG_MIGRATION.code,
    )

    // ================================ 全新迁移 ================================

    @Test
    fun `fresh plan creates label field with design-doc attributes`() {
        val plan = TagMigrationPlanner.plan(
            tenantId, spaceId, existingField = null,
            tags = listOf(tag(1)),
            relations = emptyList(),
            membershipsByIdentity = emptyMap(),
            newFieldId = newFieldId,
        )

        val field = plan.labelField ?: fail("existingField 为空时规划器应产出新建 labelField")
        assertEquals(newFieldId, field.id)
        assertEquals(tenantId, field.tenantId)
        assertEquals(spaceId, field.spaceId)
        assertEquals("migrated_tags", field.fieldKey)
        assertEquals("标签", field.displayName)
        assertEquals(AttributeCategoryEnum.LABEL.code, field.category)
        assertEquals(AttributeValueTypeEnum.MULTISELECT.code, field.valueType)
        assertEquals(false, field.required)
        assertEquals(true, field.filterable)
        assertEquals(true, field.listVisible)
        assertEquals(AttributeSourceEnum.TAG_MIGRATION.code, field.source)
    }

    @Test
    fun `fresh plan maps every tag to option with uuid value and color`() {
        val plan = TagMigrationPlanner.plan(
            tenantId, spaceId, existingField = null,
            tags = listOf(tag(1, uuid = "uuid-a", color = "#112233"), tag(2, uuid = "uuid-b", color = null)),
            relations = emptyList(),
            membershipsByIdentity = emptyMap(),
            newFieldId = newFieldId,
        )

        assertEquals(2, plan.options.size)
        val first = plan.options[0]
        assertEquals(newFieldId, first.fieldId)
        assertEquals(tenantId, first.tenantId)
        assertEquals(spaceId, first.spaceId)
        assertEquals("tag-1", first.optionLabel)
        assertEquals("uuid-a", first.optionValue)
        assertEquals("#112233", first.optionColor)
        assertEquals("uuid-b", plan.options[1].optionValue)
        assertNull(plan.options[1].optionColor)
        assertEquals(0, plan.options[0].sortOrder)
        assertEquals(1, plan.options[1].sortOrder)
    }

    @Test
    fun `optionValue falls back to tag id when uuid blank`() {
        val plan = TagMigrationPlanner.plan(
            tenantId, spaceId, existingField = null,
            tags = listOf(tag(7, uuid = null), tag(8, uuid = "")),
            relations = emptyList(),
            membershipsByIdentity = emptyMap(),
            newFieldId = newFieldId,
        )

        assertEquals(listOf("tag_7", "tag_8"), plan.options.map { it.optionValue })
    }

    // ================================ 目标展开与并集 ================================

    @Test
    fun `membership and identity targets expand to merge docs keyed by f_token`() {
        val plan = TagMigrationPlanner.plan(
            tenantId, spaceId, existingField = null,
            tags = listOf(tag(1, uuid = "uuid-a"), tag(2, uuid = "uuid-b")),
            relations = listOf(
                relation(1, "membership", 100),
                relation(2, "membership", 100),
                relation(1, "identity", 500),
            ),
            membershipsByIdentity = mapOf(500L to listOf(201L, 202L)),
            newFieldId = newFieldId,
        )

        assertEquals(
            mapOf(
                100L to """{"f_901":["uuid-a","uuid-b"]}""",
                201L to """{"f_901":["uuid-a"]}""",
                202L to """{"f_901":["uuid-a"]}""",
            ),
            plan.mergesByMembershipId,
        )
    }

    @Test
    fun `duplicate and cross-type relations to same membership dedupe into one union doc`() {
        val plan = TagMigrationPlanner.plan(
            tenantId, spaceId, existingField = null,
            tags = listOf(tag(1, uuid = "uuid-a"), tag(2, uuid = "uuid-b")),
            relations = listOf(
                relation(1, "membership", 100),
                relation(1, "membership", 100),   // 重复绑定
                relation(2, "identity", 500),     // identity 展开(含 100)再并入
                relation(2, "membership", 100),
            ),
            membershipsByIdentity = mapOf(500L to listOf(100L, 300L)),
            newFieldId = newFieldId,
        )

        assertEquals(
            mapOf(
                100L to """{"f_901":["uuid-a","uuid-b"]}""",
                300L to """{"f_901":["uuid-b"]}""",
            ),
            plan.mergesByMembershipId,
        )
    }

    @Test
    fun `unknown target type and unknown tag are ignored without throwing`() {
        val plan = TagMigrationPlanner.plan(
            tenantId, spaceId, existingField = null,
            tags = listOf(tag(1, uuid = "uuid-a")),
            relations = listOf(
                relation(1, "group", 42),       // 未知 targetType
                relation(999, "membership", 100), // tag 不属于本空间
                relation(1, "identity", 500),     // identity 无本空间 membership
            ),
            membershipsByIdentity = mapOf(500L to emptyList()),
            newFieldId = newFieldId,
        )

        assertTrue(plan.mergesByMembershipId.isEmpty())
        assertEquals(listOf("uuid-a"), plan.options.map { it.optionValue })
    }

    // ================================ 幂等与增量 ================================

    @Test
    fun `existing field skips label field creation - second run without new relations is zero write`() {
        val plan = TagMigrationPlanner.plan(
            tenantId, spaceId, existingField = existingField(),
            tags = listOf(tag(1, uuid = "uuid-a")),
            relations = listOf(relation(1, "membership", 100)),
            membershipsByIdentity = emptyMap(),
            existingOptionValues = setOf("uuid-a"),
        )

        assertNull(plan.labelField)
        assertTrue(plan.options.isEmpty())
        assertTrue(plan.mergesByMembershipId.isEmpty())
    }

    @Test
    fun `incremental run inserts only new options and merges full union for touched memberships`() {
        val plan = TagMigrationPlanner.plan(
            tenantId, spaceId, existingField = existingField(),
            tags = listOf(tag(1, uuid = "uuid-a"), tag(3, uuid = "uuid-c")),
            relations = listOf(
                relation(1, "membership", 100), // 老值:首轮已 merge
                relation(3, "membership", 100), // 新 tag → 增量
                relation(1, "membership", 300), // 只有老值 → 不重复 merge
            ),
            membershipsByIdentity = emptyMap(),
            existingOptionValues = setOf("uuid-a"),
        )

        assertNull(plan.labelField)
        assertEquals(listOf("uuid-c"), plan.options.map { it.optionValue })
        assertEquals(900L, plan.options[0].fieldId)
        // merge 文档是完整并集(RFC 7396 浅合并整体替换),老值不丢
        assertEquals(
            mapOf(100L to """{"f_900":["uuid-a","uuid-c"]}"""),
            plan.mergesByMembershipId,
        )
    }
}
