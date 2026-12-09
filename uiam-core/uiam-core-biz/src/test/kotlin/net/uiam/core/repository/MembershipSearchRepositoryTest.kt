package net.uiam.core.repository

import org.jooq.SQLDialect
import org.jooq.impl.DSL
import org.jooq.tools.jdbc.MockConnection
import org.jooq.tools.jdbc.MockDataProvider
import org.jooq.tools.jdbc.MockExecuteContext
import org.jooq.tools.jdbc.MockResult
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import net.uiam.db.tables.IdentityMemberships
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import java.time.Instant

/**
 * pageMembershipsByCondition（高级搜索分页,Task 14）最小仓储单测。
 *
 * MockConnection 驱动真实 jOOQ 渲染路径（pageSelect 的 count + select 两条查询）,
 * 断言 Condition 谓词、SortField 排序与 limit 分页全部出现在渲染 SQL 中,
 * 排序经 jOOQ 排序对象传入而非 SQL 拼接。
 *
 * **DB coverage gap:** 不在真实 MySQL/PostgreSQL 上执行,方言语义未在此验证。
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
class MembershipSearchRepositoryTest {

    private val crypto = net.uiam.core.crypto.TestUiamCryptoKeys.service()

    private val t = IdentityMemberships.IDENTITY_MEMBERSHIPS

    /** 捕获最后执行的 SQL/绑定;count 查询返回罐头计数,select 返回空结果集。 */
    private class Capture(private val table: org.jooq.Table<*>, private val cannedCount: Int) : MockDataProvider {
        var lastSql: String = ""
        var lastBinds: List<Any?> = emptyList()

        override fun execute(ctx: MockExecuteContext): Array<MockResult> {
            lastSql = ctx.sql().lowercase().replace("`", "")
            lastBinds = ctx.bindings()?.toList().orEmpty()
            val dsl = DSL.using(SQLDialect.MYSQL)
            return when {
                // pageSelect 内部先执行 fetchCount 的 count 查询:必须返回一条 count 行
                ctx.sql().trim().lowercase().startsWith("select count") -> {
                    val countField = DSL.field("count", Int::class.java)
                    val result = dsl.newResult(countField)
                    val rec = dsl.newRecord(countField)
                    rec.setValue(countField, cannedCount)
                    result.add(rec)
                    arrayOf(MockResult(1, result))
                }
                ctx.sql().trim().lowercase().startsWith("select") ->
                    arrayOf(MockResult(0, dsl.newResult(*table.fields())))
                else -> arrayOf(MockResult(1, null))
            }
        }
    }

    private fun repo(cannedCount: Int = 3): Pair<MembershipRepository, Capture> {
        val capture = Capture(t, cannedCount)
        val snowflake = SnowflakeIdGenerator(workerId = 1, epoch = Instant.parse("2026-01-01T00:00:00Z"))
        return MembershipRepository(DSL.using(MockConnection(capture), SQLDialect.MYSQL), snowflake, crypto) to capture
    }

    @Test
    fun `pageMembershipsByCondition renders predicates order by and limit`() {
        val (r, c) = repo(cannedCount = 3)
        val condition = t.TENANT_ID.eq(9L)
            .and(t.SPACE_ID.eq(77L))
            .and(t.DELETED_AT.isNull)
            .and(t.USERNAME.eq("zhang"))

        val page = r.pageMembershipsByCondition(condition, listOf(t.CREATED_AT.desc()), 2, 50)

        // count 行驱动 total;select 空结果 → data 空
        assertEquals(3L, page.pagination.total)
        assertTrue(page.data.isEmpty())

        // 最后一条 select:基线谓词 + 过滤谓词 + jOOQ 排序对象渲染的 order by + limit 分页
        val sql = c.lastSql
        assertTrue(sql.contains("tenant_id = ?"), sql)
        assertTrue(sql.contains("space_id = ?"), sql)
        assertTrue(sql.contains("deleted_at is null"), sql)
        assertTrue(sql.contains("username = ?"), sql)
        assertTrue(sql.contains("order by identity_memberships.created_at desc"), sql)
        assertTrue(sql.contains("limit"), sql)
        // 谓词值只能以绑定参数出现,不内联 SQL 文本
        assertTrue(c.lastBinds.contains(9L), "binds=${c.lastBinds}")
        assertTrue(c.lastBinds.contains(77L), "binds=${c.lastBinds}")
        assertTrue(c.lastBinds.contains("zhang"), "binds=${c.lastBinds}")
        assertTrue(!sql.contains("'zhang'"), sql)
    }
}
