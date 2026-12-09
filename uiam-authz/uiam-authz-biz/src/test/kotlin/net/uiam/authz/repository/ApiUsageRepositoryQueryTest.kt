package net.uiam.authz.repository

import org.jooq.DSLContext
import org.jooq.SQLDialect
import org.jooq.impl.DSL
import org.jooq.tools.jdbc.MockConnection
import org.jooq.tools.jdbc.MockDataProvider
import org.jooq.tools.jdbc.MockExecuteContext
import org.jooq.tools.jdbc.MockResult
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import net.uiam.db.tables.AuthzApiUsage
import java.time.LocalDateTime

/**
 * API 使用记录仓储 SQL 形状测试（jOOQ MockConnection，无活库）。
 *
 * 关键形状：先按 uk 四字段定位（tenant/member/method/path），未命中走插入
 * （含 first_used_at 与计数初值 1）。
 */
class ApiUsageRepositoryQueryTest {

    private val table = AuthzApiUsage.AUTHZ_API_USAGE

    private class CapturingProvider(
        private val table: AuthzApiUsage
    ) : MockDataProvider {
        val sqls = mutableListOf<String>()

        override fun execute(ctx: MockExecuteContext): Array<MockResult> {
            sqls.add(ctx.sql().lowercase().replace("`", ""))
            val result = DSL.using(SQLDialect.MYSQL).newResult(*table.fields())
            return arrayOf(MockResult(0, result))
        }
    }

    private fun newRepo(provider: CapturingProvider): ApiUsageRepository {
        val dsl: DSLContext = DSL.using(MockConnection(provider), SQLDialect.MYSQL)
        return ApiUsageRepository(dsl, Mockito.mock(SnowflakeIdGenerator::class.java))
    }

    @Test
    fun `locates by natural key then inserts with usage facts`() {
        val provider = CapturingProvider(table)
        val repo = newRepo(provider)

        repo.recordUsage(7L, 9L, "GET", "/admv1/users/{id}", LocalDateTime.now())

        assertEquals(2, provider.sqls.size, "应恰好两步：select 定位 + insert")
        val select = provider.sqls[0]
        val insert = provider.sqls[1]

        assertTrue(select.contains("select"), "首句应定位查询，实际: $select")
        assertTrue(select.contains("tenant_id"))
        assertTrue(select.contains("membership_id"))
        assertTrue(select.contains("method"))
        assertTrue(select.contains("path"))

        assertTrue(insert.contains("insert into"), "未命中应走插入，实际: $insert")
        assertTrue(insert.contains("first_used_at"))
        assertTrue(insert.contains("last_used_at"))
        assertTrue(insert.contains("use_count"))
    }
}
