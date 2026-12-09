package net.uiam.core.repository

import org.jooq.Record
import org.jooq.impl.DSL
import org.jooq.tools.jdbc.MockConnection
import org.jooq.tools.jdbc.MockDataProvider
import org.jooq.tools.jdbc.MockExecuteContext
import org.jooq.tools.jdbc.MockResult
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import net.uiam.core.search.MembershipRsqlFilterAdapter
import net.uiam.db.tables.IdentityMemberships
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import java.time.Instant

/**
 * pageMembershipsBySpaceFilter 基线谓词测试（/admv1/spaces/{spaceId}/users 迁移，Task 2）。
 *
 * MockConnection 驱动真实 jOOQ 渲染路径：断言 space 路径参数、软删、status=1（端点现状
 * 仅列活跃成员）恒在 WHERE，且适配器编译产物 AND 追加其后——空间边界不可被查询语言覆盖。
 *
 * **DB coverage gap:** 不在真实 MySQL/PostgreSQL 上执行，方言语义未在此验证。
 *
 * @author UIAM Team
 * @since 2026-08-29
 */
class MembershipSpaceFilterRepositoryTest {

    private val crypto = net.uiam.core.crypto.TestUiamCryptoKeys.service()

    private val table = IdentityMemberships.IDENTITY_MEMBERSHIPS

    private class CapturingProvider(val table: org.jooq.Table<*>) : MockDataProvider {
        var lastSql: String = ""
        var lastBinds: List<Any?> = emptyList()

        override fun execute(ctx: MockExecuteContext): Array<MockResult> {
            lastSql = ctx.sql().lowercase().replace("`", "")
            lastBinds = ctx.bindings()?.toList().orEmpty()
            val sqlLower = ctx.sql().trim().lowercase()
            val dsl = DSL.using(org.jooq.SQLDialect.MYSQL)
            return when {
                // pageSelect 内部先执行 fetchCount 的 count 查询：必须返回一条 count 行
                sqlLower.startsWith("select count") -> {
                    val countField = DSL.field("count", Int::class.java)
                    val result = dsl.newResult(countField)
                    val rec = dsl.newRecord(countField)
                    rec.setValue(countField, 0)
                    result.add(rec)
                    arrayOf(MockResult(1, result))
                }
                sqlLower.startsWith("select") -> arrayOf(MockResult(0, dsl.newResult(*table.fields())))
                else -> arrayOf(MockResult(1, null))
            }
        }
    }

    private fun newRepo(provider: CapturingProvider): MembershipRepository =
        MembershipRepository(
            DSL.using(MockConnection(provider), org.jooq.SQLDialect.MYSQL),
            SnowflakeIdGenerator(1, Instant.parse("2026-01-01T00:00:00Z")),
            crypto
        )

    @Test
    fun `baseline binds space soft-delete and active status`() {
        val provider = CapturingProvider(table)
        newRepo(provider).pageMembershipsBySpaceFilter(
            spaceId = 77L,
            extraCondition = null,
            orderBy = MembershipRsqlFilterAdapter.DEFAULT_SORT,
            pageNum = 1,
            pageSize = 20
        )
        val sql = provider.lastSql
        assertTrue(sql.contains("deleted_at is null"), "expected soft-delete baseline; sql=$sql")
        assertTrue(sql.contains("space_id"), "expected space baseline; sql=$sql")
        assertTrue(sql.contains("status"), "expected active-status baseline; sql=$sql")
        val binds = provider.lastBinds
        assertTrue(77L in binds, "expected space bind; binds=$binds")
        assertTrue(1 in binds, "expected status=1 bind; binds=$binds")
    }

    @Test
    fun `compiled filter and keyword and after baseline`() {
        val provider = CapturingProvider(table)
        val extra = listOfNotNull(
            MembershipRsqlFilterAdapter.parse("username==*amy*"),
            MembershipRsqlFilterAdapter.keyword("bob")
        ).reduceOrNull { acc, next -> acc.and(next) }!!
        newRepo(provider).pageMembershipsBySpaceFilter(77L, extra, MembershipRsqlFilterAdapter.sort("username"), 2, 10)
        val sql = provider.lastSql
        assertTrue(sql.contains("username"), "expected compiled filter column; sql=$sql")
        assertTrue(sql.contains("like"), "expected contains predicate; sql=$sql")
        assertTrue(sql.contains("display_name"), "expected keyword OR field; sql=$sql")
        assertTrue(sql.contains("order by"), "expected ordering; sql=$sql")
        // space 基线仍在：路径参数不可被查询语言覆盖
        assertTrue(77L in provider.lastBinds, "expected space bind; binds=${provider.lastBinds}")
    }
}
