package net.uiam.core.domain.query

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import tools.jackson.databind.json.JsonMapper

/**
 * UserSearchCriteria Jackson 反序列化契约（snake_case + 组/叶节点判别）。
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
class UserSearchCriteriaTest {

    // Jackson 3(tools.jackson,生产同款)+ findAndAddModules 注册 kotlin 模块
    private val mapper = JsonMapper.builder().findAndAddModules().build()

    @Test
    fun `deserializes full criteria with nested groups and leaves`() {
        val json = """
            {
              "root": {
                "logic": "and",
                "conditions": [
                  {"field": "username", "operator": "eq", "value": "alice"},
                  {
                    "logic": "or",
                    "conditions": [
                      {"field_uuid": "uuid-number", "operator": "between", "value": [1, 100]},
                      {"field_uuid": "uuid-label", "operator": "contains_any", "value": ["opt-1", "opt-2"]}
                    ]
                  }
                ]
              },
              "page_num": 2,
              "page_size": 50,
              "sort_by": "created_at",
              "sort_direction": "desc"
            }
        """.trimIndent()

        val criteria = mapper.readValue(json, UserSearchCriteria::class.java)

        assertEquals(2L, criteria.pageNum)
        assertEquals(50L, criteria.pageSize)
        assertEquals("created_at", criteria.sortBy)
        assertEquals("desc", criteria.sortDirection)
        assertEquals("and", criteria.root.logic)

        val leaf = criteria.root.conditions[0]
        assertTrue(!leaf.isGroup)
        assertEquals("username", leaf.field)
        assertEquals("eq", leaf.operator)
        assertEquals("alice", leaf.value)

        val nested = criteria.root.conditions[1]
        assertTrue(nested.isGroup)
        assertEquals("or", nested.logic)
        assertEquals(2, nested.conditions!!.size)
        assertEquals(listOf(1, 100), nested.conditions!![0].value)
    }

    @Test
    fun `deserializes with defaults when optional fields absent`() {
        val json = """{"root":{"logic":"and","conditions":[{"field":"status","operator":"eq","value":1}]}}"""

        val criteria = mapper.readValue(json, UserSearchCriteria::class.java)

        assertEquals(1L, criteria.pageNum)
        assertEquals(20L, criteria.pageSize)
        assertEquals(null, criteria.sortBy)
        assertEquals(null, criteria.sortDirection)
        assertEquals(1, criteria.root.conditions.size)
        assertEquals(1, criteria.root.conditions[0].value)
    }

    @Test
    fun `leaf conditions default to empty list`() {
        val group = mapper.readValue(
            """{"logic":"and","conditions":[]}""",
            UserSearchGroup::class.java,
        )
        assertTrue(group.conditions.isEmpty())
    }
}
