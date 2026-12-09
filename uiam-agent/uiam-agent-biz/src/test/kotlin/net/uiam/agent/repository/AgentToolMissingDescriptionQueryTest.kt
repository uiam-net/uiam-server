package net.uiam.agent.repository

import org.jooq.DSLContext
import org.jooq.SQLDialect
import org.jooq.impl.DSL
import org.jooq.tools.jdbc.MockConnection
import org.jooq.tools.jdbc.MockDataProvider
import org.jooq.tools.jdbc.MockExecuteContext
import org.jooq.tools.jdbc.MockResult
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import net.uiam.db.tables.AgentTools
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator

/**
 * MCP 工具描述 AI 目标集查询的 SQL 形状测试（基建同 PermissionMissingDescriptionQueryTest）。
 *
 * 关键安全形状：tenant 谓词 + 未删 + 描述为空基线必须同时出现——
 * AI 只能看本租户自建工具，系统内置（tenant_id=0）与已删工具不进入目标集。
 */
class AgentToolMissingDescriptionQueryTest {

    private val table = AgentTools.AGENT_TOOLS

    private class CapturingProvider(
        private val table: AgentTools
    ) : MockDataProvider {
        var lastSql: String? = null

        override fun execute(ctx: MockExecuteContext): Array<MockResult> {
            lastSql = ctx.sql().lowercase().replace("`", "")
            val result = DSL.using(SQLDialect.MYSQL).newResult(*table.fields())
            return arrayOf(MockResult(0, result))
        }
    }

    private fun newRepo(provider: CapturingProvider): AgentToolRepository {
        val dsl: DSLContext = DSL.using(MockConnection(provider), SQLDialect.MYSQL)
        // 查询路径不触达 ID 生成，mock 掉 Snowflake 依赖
        return AgentToolRepository(dsl, Mockito.mock(SnowflakeIdGenerator::class.java))
    }

    @Test
    fun `findMissingDescriptions should enforce tenant soft-delete and empty description`() {
        val provider = CapturingProvider(table)
        val repo = newRepo(provider)

        repo.findMissingDescriptions(tenantId = 42L, limit = 50)

        val sql = provider.lastSql.orEmpty()
        assertTrue(sql.contains("tenant_id"))
        assertTrue(sql.contains("deleted_at is null"))
        assertTrue(sql.contains("description is null"))
        assertTrue(sql.contains("limit"))
    }
}
