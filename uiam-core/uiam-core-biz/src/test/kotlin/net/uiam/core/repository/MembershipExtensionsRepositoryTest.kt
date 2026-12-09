package net.uiam.core.repository

import org.jooq.SQLDialect
import org.jooq.impl.DSL
import org.jooq.tools.jdbc.MockConnection
import org.jooq.tools.jdbc.MockDataProvider
import org.jooq.tools.jdbc.MockExecuteContext
import org.jooq.tools.jdbc.MockResult
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import net.uiam.db.tables.IdentityMemberships
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import java.time.Instant

/**
 * extensions 写原语必须按方言渲染：PG jsonb 算子 / MySQL JSON 函数（Task 7 双库分支）。
 *
 * MockConnection 驱动真实 jOOQ 渲染路径，断言渲染 SQL（小写、去反引号）的精确子串；
 * 并覆盖安全约束：非法 token 在拼装任何 SQL 之前即抛出。
 *
 * **DB coverage gap:** 不在真实 MySQL/PostgreSQL 上执行，方言语义未在此验证。
 */
class MembershipExtensionsRepositoryTest {

    private val crypto = net.uiam.core.crypto.TestUiamCryptoKeys.service()

    private val t = IdentityMemberships.IDENTITY_MEMBERSHIPS

    private class Capture : MockDataProvider {
        var lastSql: String = ""
        var lastBinds: List<Any?> = emptyList()
        var executed: Boolean = false

        /** 可选：SELECT 查询返回的罐头结果（默认按 update 返回 1 行受影响）。 */
        var cannedSelect: MockResult? = null

        override fun execute(ctx: MockExecuteContext): Array<MockResult> {
            executed = true
            lastSql = ctx.sql().lowercase().replace("`", "")
            lastBinds = ctx.bindings()?.toList().orEmpty()
            return if (cannedSelect != null) arrayOf(cannedSelect!!) else arrayOf(MockResult(1, null))
        }
    }

    private fun repo(dialect: SQLDialect): Pair<MembershipRepository, Capture> {
        val capture = Capture()
        val dsl = DSL.using(MockConnection(capture), dialect)
        return MembershipRepository(dsl, SnowflakeIdGenerator(1, Instant.parse("2026-01-01T00:00:00Z")), crypto) to capture
    }

    @Test
    fun `merge renders jsonb concat on postgres`() {
        val (r, c) = repo(SQLDialect.POSTGRES)
        r.mergeExtensions(1L, """{"f_1":"x"}""")
        // PG 方言标识符带双引号，故只断言表达式子串本身
        assertTrue(c.lastSql.contains("coalesce(extensions, '{}'::jsonb) || cast(? as jsonb)"), c.lastSql)
    }

    @Test
    fun `merge renders json_merge_patch on mysql`() {
        val (r, c) = repo(SQLDialect.MYSQL)
        r.mergeExtensions(1L, """{"f_1":"x"}""")
        assertTrue(c.lastSql.contains("json_merge_patch(coalesce(extensions, json_object()), cast(? as json))"), c.lastSql)
        assertTrue(c.lastSql.contains("update identity_memberships"), c.lastSql)
    }

    @Test
    fun `merge binds partial json as parameter`() {
        val (r, c) = repo(SQLDialect.POSTGRES)
        r.mergeExtensions(1L, """{"f_1":"x"}""")
        // partialJson 只能以绑定参数出现，绝不允许内联进 SQL 文本
        assertTrue(!c.lastSql.contains(""""f_1""""))
    }

    @Test
    fun `remove keys chains minus operator on postgres`() {
        val (r, c) = repo(SQLDialect.POSTGRES)
        r.removeExtensionKeys(1L, listOf("f_1", "f_2"))
        assertTrue(c.lastSql.contains("extensions - 'f_1' - 'f_2'"), c.lastSql)
    }

    @Test
    fun `remove keys renders json_remove paths on mysql`() {
        val (r, c) = repo(SQLDialect.MYSQL)
        r.removeExtensionKeys(1L, listOf("f_1", "f_2"))
        assertTrue(c.lastSql.contains("""json_remove(extensions, '${'$'}."f_1"', '${'$'}."f_2"')"""), c.lastSql)
    }

    @Test
    fun `clear key filters existence per dialect`() {
        val (rp, cp) = repo(SQLDialect.POSTGRES)
        rp.clearExtensionKeyFromAllMemberships(9L, 77L, "f_123")
        assertTrue(cp.lastSql.contains("extensions - 'f_123'"), cp.lastSql)
        assertTrue(cp.lastSql.contains("jsonb_exists(extensions, 'f_123')"), cp.lastSql)

        val (rm, cm) = repo(SQLDialect.MYSQL)
        rm.clearExtensionKeyFromAllMemberships(9L, 77L, "f_123")
        assertTrue(cm.lastSql.contains("json_contains_path"), cm.lastSql)
        assertTrue(cm.lastSql.contains("json_remove"), cm.lastSql)
        // tenant/space 为绑定参数（显式实参，不走上下文推断）
        assertTrue(9L in cm.lastBinds.filterIsInstance<Long>(), cm.lastBinds.toString())
        assertTrue(77L in cm.lastBinds.filterIsInstance<Long>(), cm.lastBinds.toString())
    }

    @Test
    fun `illegal token is rejected before any sql is executed`() {
        val (r, c) = repo(SQLDialect.MYSQL)
        assertThrows(IllegalStateException::class.java) {
            r.removeExtensionKeys(1L, listOf("f_1", "evil; drop table"))
        }
        // 安全约束：非法 token 必须在任何 SQL 拼装/执行之前抛出
        assertEquals("", c.lastSql)
        assertTrue(!c.executed)
    }

    @Test
    fun `illegal token rejected for clear key cascade`() {
        val (r, c) = repo(SQLDialect.POSTGRES)
        assertThrows(IllegalStateException::class.java) {
            r.clearExtensionKeyFromAllMemberships(9L, 77L, "f_1' or '1'='1")
        }
        assertEquals("", c.lastSql)
        assertTrue(!c.executed)
    }

    @Test
    fun `listExtensionsByIds maps null extensions to empty object`() {
        val (r, c) = repo(SQLDialect.MYSQL)
        val dsl = DSL.using(SQLDialect.MYSQL)
        val result = dsl.newResult(t.ID, t.EXTENSIONS)
        dsl.newRecord(t.ID, t.EXTENSIONS).apply {
            setValue(t.ID, 1L)
            setValue(t.EXTENSIONS, null)
            result.add(this)
        }
        dsl.newRecord(t.ID, t.EXTENSIONS).apply {
            setValue(t.ID, 2L)
            setValue(t.EXTENSIONS, """{"f_1":"a"}""")
            result.add(this)
        }
        c.cannedSelect = MockResult(2, result)

        val map = r.listExtensionsByIds(listOf(1L, 2L))

        assertEquals("{}", map[1L])
        assertEquals("""{"f_1":"a"}""", map[2L])
        assertTrue(c.lastSql.contains("extensions"), c.lastSql)
    }

    @Test
    fun `updates also touch updated_at`() {
        val (r, c) = repo(SQLDialect.POSTGRES)
        r.mergeExtensions(1L, """{"f_1":"x"}""")
        assertTrue(c.lastSql.contains("updated_at"), c.lastSql)

        val (r2, c2) = repo(SQLDialect.MYSQL)
        r2.removeExtensionKeys(1L, listOf("f_1"))
        assertTrue(c2.lastSql.contains("updated_at"), c2.lastSql)

        val (r3, c3) = repo(SQLDialect.MYSQL)
        r3.clearExtensionKeyFromAllMemberships(9L, 77L, "f_1")
        assertTrue(c3.lastSql.contains("updated_at"), c3.lastSql)
    }
}
