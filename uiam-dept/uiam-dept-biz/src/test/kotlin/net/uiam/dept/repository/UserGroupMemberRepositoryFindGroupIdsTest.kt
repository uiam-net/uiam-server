package net.uiam.dept.repository

import org.jooq.impl.DSL
import org.jooq.tools.jdbc.MockConnection
import org.jooq.tools.jdbc.MockDataProvider
import org.jooq.tools.jdbc.MockExecuteContext
import org.jooq.tools.jdbc.MockResult
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import net.uiam.db.tables.IdentityGroupMembers
import java.time.Instant

/**
 * Minimal test for [UserGroupMemberRepository.findGroupIdsByUserId].
 *
 * Drives the repo through a real [org.jooq.DSLContext] backed by jOOQ's in-memory
 * [MockDataProvider] (no Docker / live DB) — consistent with AppAccessPolicyRepositoryTest.
 * Verifies the rendered SQL shape (filter on `user_id`, select `user_group_id`) and that the
 * returned Long list is mapped from the result rows.
 */
class UserGroupMemberRepositoryFindGroupIdsTest {

    private val table = IdentityGroupMembers.IDENTITY_GROUP_MEMBERS

    private val snowflake = SnowflakeIdGenerator(
        workerId = 1, epoch = Instant.parse("2026-01-01T00:00:00Z")
    )

    private class CapturingProvider(
        val table: IdentityGroupMembers,
    ) : MockDataProvider {
        /** 预设：直接给定 SELECT user_group_id 返回的 groupId 列表。 */
        var selectGroupIds: List<Long> = emptyList()
        var lastSql: String? = null
        var lastBinds: List<Any?> = emptyList()

        override fun execute(ctx: MockExecuteContext): Array<MockResult> {
            lastSql = ctx.sql().trim().lowercase().replace("`", "")
            lastBinds = ctx.bindings()?.toList().orEmpty()
            val sqlLower = ctx.sql().trim().lowercase()
            return if (sqlLower.startsWith("select")) {
                // repo 用 .fetch(gm.USER_GROUP_ID) 取 Record1<Long>，构造对应结果集
                val result = DSL.using(SQL_DIALECT).newResult(table.USER_GROUP_ID)
                selectGroupIds.forEach { gid ->
                    val rec = DSL.using(SQL_DIALECT).newRecord(table.USER_GROUP_ID)
                    rec.set(table.USER_GROUP_ID, gid)
                    result.add(rec)
                }
                arrayOf(MockResult(selectGroupIds.size, result))
            } else {
                arrayOf(MockResult(0, null))
            }
        }
    }

    private fun newRepo(provider: CapturingProvider): UserGroupMemberRepository {
        val dsl = DSL.using(MockConnection(provider), SQL_DIALECT)
        return UserGroupMemberRepository(dsl, snowflake)
    }

    @Test
    fun `findGroupIdsByUserId filters by user_id and returns group ids`() {
        val provider = CapturingProvider(table).apply { selectGroupIds = listOf(11L, 22L) }
        val repo = newRepo(provider)

        val result = repo.findGroupIdsByUserId(100L)

        assertEquals(listOf(11L, 22L), result)
        val sql = provider.lastSql!!
        assertTrue(sql.contains("select"), "expected SELECT; sql=$sql")
        assertTrue(sql.contains("identity_group_members"), "expected table; sql=$sql")
        assertTrue(sql.contains("user_id ="), "expected user_id filter; sql=$sql")
        assertEquals(listOf(100L), provider.lastBinds, "expected userId bind")
    }

    @Test
    fun `findGroupIdsByUserId returns empty list when no rows`() {
        val provider = CapturingProvider(table)
        val repo = newRepo(provider)

        val result = repo.findGroupIdsByUserId(999L)

        assertTrue(result.isEmpty())
    }

    private companion object {
        @JvmField
        val SQL_DIALECT: org.jooq.SQLDialect = org.jooq.SQLDialect.MYSQL
    }
}
