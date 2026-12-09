package net.uiam.authz.repository

import kotlin.test.assertEquals
import kotlin.test.assertTrue
import org.jooq.SQLDialect
import org.jooq.impl.DSL
import org.jooq.tools.jdbc.MockConnection
import org.jooq.tools.jdbc.MockDataProvider
import org.jooq.tools.jdbc.MockExecuteContext
import org.jooq.tools.jdbc.MockResult
import org.junit.jupiter.api.Test

/**
 * 空间授权模型绑定仓储 SQL 形状测试（多模型权限系统，jOOQ MockConnection，无活库）。
 *
 * 关键形状：模型查询为窄列点查；绑定更新为覆盖式 update；
 * 后代遍历逐层按 parent_id in 查询（无递归 CTE，双库可移植）。
 */
class SpaceAuthzModelRepositoryQueryTest {

    private class CapturingProvider : MockDataProvider {
        val sqls = mutableListOf<String>()

        override fun execute(ctx: MockExecuteContext): Array<MockResult> {
            val sql = ctx.sql().lowercase().replace("`", "")
            sqls.add(sql)
            return arrayOf(MockResult(0, DSL.using(SQLDialect.MYSQL).newResult()))
        }
    }

    private fun newRepo(provider: CapturingProvider) = SpaceAuthzModelRepository(
        DSL.using(MockConnection(provider), SQLDialect.MYSQL)
    )

    @Test
    fun `findAuthzModelBySpaceId is narrow column point query`() {
        val provider = CapturingProvider()
        val repo = newRepo(provider)

        val model = repo.findAuthzModelBySpaceId(9L)

        assertEquals(null, model, "mock 返回空")
        assertEquals(1, provider.sqls.size, "只发一句 select")
        val sql = provider.sqls[0]
        assertTrue("authz_model" in sql, "窄列查询模型值")
        assertTrue("tenant_spaces" in sql, "查空间表")
        assertTrue("id = ?" in sql, "按主键点查")
        assertTrue("deleted_at is null" in sql, "排除软删")
    }

    @Test
    fun `updateAuthzModel is guarded overwrite`() {
        val provider = CapturingProvider()
        val repo = newRepo(provider)

        val affected = repo.updateAuthzModel(9L, "abac", by = 42L)

        assertEquals(0, affected, "mock 返回 0 行")
        assertEquals(1, provider.sqls.size)
        val sql = provider.sqls[0]
        assertTrue(sql.startsWith("update tenant_spaces"))
        assertTrue("authz_model = ?" in sql, "覆盖绑定值")
        assertTrue("id = ?" in sql && "deleted_at is null" in sql, "主键 + 未删除守卫")
    }

    @Test
    fun `findDescendantIds walks breadth first with no recursion`() {
        val provider = CapturingProvider()
        val repo = newRepo(provider)

        val descendants = repo.findDescendantIds(1L)

        assertTrue(descendants.isEmpty(), "mock 返回空集（每层空结果即停）")
        assertEquals(1, provider.sqls.size, "首层无后代即只发一句")
        val sql = provider.sqls[0]
        assertTrue("parent_id in (?, ?)" !in sql, "不出现递归假设")
        assertTrue("parent_id in (?)" in sql, "按父 id 批量查子层")
    }
}
