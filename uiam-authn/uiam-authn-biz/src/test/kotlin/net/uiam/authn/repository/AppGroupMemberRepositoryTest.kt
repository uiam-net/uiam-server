package net.uiam.authn.repository

import org.jooq.DSLContext
import org.jooq.Record2
import org.jooq.impl.DSL
import org.jooq.tools.jdbc.MockConnection
import org.jooq.tools.jdbc.MockDataProvider
import org.jooq.tools.jdbc.MockExecuteContext
import org.jooq.tools.jdbc.MockResult
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import net.uiam.authn.domain.entity.AppGroupMemberEntity
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import net.uiam.db.tables.AuthnAppGroupMembers
import java.time.Instant

/**
 * AppGroupMemberRepository unit tests.
 *
 * ## Test infrastructure
 * Follows the pattern established by `AppAccessPolicyRepositoryTest` (Task 3): the project has
 * no Repository integration-test harness (no Testcontainers/H2/base class), so the repository
 * is driven through a real [DSLContext] backed by jOOQ's in-memory [MockDataProvider] — zero
 * new dependencies, runs anywhere without Docker.
 *
 * This exercises the real code paths: rendered SQL for `findAppIdsByGroupIds` (the
 * `GROUP_ID IN (...)` + `TENANT_ID` + `DELETED_AT IS NULL` predicates), the `Record` ->
 * `Map<groupId, List<appId>>` grouping, and the soft-delete `UPDATE` shape.
 *
 * **DB coverage gap:** this does NOT execute against a live MySQL/PostgreSQL instance, so
 * dialect-specific SQL semantics are not verified here. Same coverage profile as Task 3.
 */
class AppGroupMemberRepositoryTest {

    private val table = AuthnAppGroupMembers.AUTHN_APP_GROUP_MEMBERS

    /**
     * Captures the last executed SQL/binds and serves canned results:
     *  - SELECT  -> rows pre-loaded via [loadSelectRows] (empty by default)
     *  - INSERT  -> 1 affected row
     *  - UPDATE  -> configurable affected-row count ([updateRows], default 1)
     */
    private class CapturingProvider(
        val table: AuthnAppGroupMembers,
        var updateRows: Int = 1,
    ) : MockDataProvider {
        /** Last executed SQL, lower-cased with backtick quoting removed (portable to assert). */
        var lastSql: String? = null
        var lastBinds: List<Any?> = emptyList()
        private var selectRows: List<Record2<Long, Long>> = emptyList()

        fun loadSelectRows(rows: List<Record2<Long, Long>>) {
            selectRows = rows
        }

        override fun execute(ctx: MockExecuteContext): Array<MockResult> {
            lastSql = ctx.sql().lowercase().replace("`", "")
            lastBinds = ctx.bindings()?.toList().orEmpty()
            val sqlLower = ctx.sql().trim().lowercase()
            return if (sqlLower.startsWith("select")) {
                val result = DSL.using(SQLDialect_MYSQL).newResult(table.GROUP_ID, table.APP_ID)
                selectRows.forEach { result.add(it) }
                arrayOf(MockResult(selectRows.size, result))
            } else {
                arrayOf(MockResult(updateRows, null))
            }
        }
    }

    private val snowflake = SnowflakeIdGenerator(
        workerId = 1, epoch = Instant.parse("2026-01-01T00:00:00Z")
    )

    private fun newRepo(provider: CapturingProvider): Pair<AppGroupMemberRepository, DSLContext> {
        val dsl = DSL.using(MockConnection(provider), SQLDialect_MYSQL)
        return AppGroupMemberRepository(dsl, snowflake) to dsl
    }

    /** Builds a jOOQ [Record2] carrying only GROUP_ID + APP_ID (what findAppIdsByGroupIds selects). */
    private fun row(dsl: DSLContext, groupId: Long, appId: Long): Record2<Long, Long> {
        val rec = dsl.newRecord(table.GROUP_ID, table.APP_ID)
        rec.set(table.GROUP_ID, groupId)
        rec.set(table.APP_ID, appId)
        return rec
    }

    // ----------------------------------------------------------------------
    // findAppIdsByGroupIds — empty-input short-circuit
    // ----------------------------------------------------------------------

    @Test
    fun `findAppIdsByGroupIds with empty groupIds returns empty map without querying`() {
        val provider = CapturingProvider(table)
        val (repo, _) = newRepo(provider)

        val result = repo.findAppIdsByGroupIds(10L, emptyList())

        assertTrue(result.isEmpty())
        assertTrue(provider.lastSql == null, "should not execute any SQL for empty input")
    }

    // ----------------------------------------------------------------------
    // findAppIdsByGroupIds — SQL shape
    // ----------------------------------------------------------------------

    @Test
    fun `findAppIdsByGroupIds builds GROUP_ID IN plus tenant and soft-delete filters`() {
        val provider = CapturingProvider(table)
        val (repo, _) = newRepo(provider)

        repo.findAppIdsByGroupIds(10L, listOf(1L, 2L))

        val sql = provider.lastSql!!
        assertTrue(sql.startsWith("select"), "expected SELECT; sql=$sql")
        assertTrue(sql.contains("group_id"), "expected group_id column; sql=$sql")
        assertTrue(sql.contains("app_id"), "expected app_id column; sql=$sql")
        assertTrue(sql.contains("group_id in"), "expected GROUP_ID IN filter; sql=$sql")
        assertTrue(sql.contains("tenant_id ="), "expected tenant filter; sql=$sql")
        assertTrue(sql.contains("deleted_at is null"), "expected soft-delete filter; sql=$sql")
        assertFalse(sql.contains("delete from"), "must not hard-delete; sql=$sql")
        // The tenant bind value should be present.
        assertTrue(provider.lastBinds.contains(10L), "expected tenantId=10 in binds; binds=${provider.lastBinds}")
    }

    // ----------------------------------------------------------------------
    // findAppIdsByGroupIds — grouping / mapping
    // ----------------------------------------------------------------------

    @Test
    fun `findAppIdsByGroupIds groups app ids by group id`() {
        val provider = CapturingProvider(table)
        val (repo, dsl) = newRepo(provider)
        provider.loadSelectRows(
            listOf(
                row(dsl, groupId = 1L, appId = 100L),
                row(dsl, groupId = 1L, appId = 101L),
                row(dsl, groupId = 2L, appId = 100L),
            )
        )

        val result = repo.findAppIdsByGroupIds(10L, listOf(1L, 2L))

        assertEquals(setOf(1L, 2L), result.keys)
        assertEquals(listOf(100L, 101L), result[1L]?.sorted())
        assertEquals(listOf(100L), result[2L])
    }

    @Test
    fun `findAppIdsByGroupIds returns empty map when no rows match`() {
        val provider = CapturingProvider(table)
        val (repo, _) = newRepo(provider)
        // No rows loaded -> mock returns empty result.

        val result = repo.findAppIdsByGroupIds(10L, listOf(1L, 2L))

        assertTrue(result.isEmpty())
    }

    // ----------------------------------------------------------------------
    // insert
    // ----------------------------------------------------------------------

    @Test
    fun `insert backfills id, uuid, createdAt and emits INSERT with all columns`() {
        val provider = CapturingProvider(table)
        val (repo, _) = newRepo(provider)

        val e = AppGroupMemberEntity(tenantId = 10L, groupId = 1L, appId = 100L, sortOrder = 3)
        val rows = repo.insert(e)

        assertEquals(1, rows)
        assertNotNull(e.id, "insert should backfill snowflake id")
        assertTrue(!e.uuid.isNullOrBlank(), "insert should backfill uuid")
        assertNotNull(e.createdAt)
        val sql = provider.lastSql!!
        assertTrue(sql.startsWith("insert into"), "expected INSERT; sql=$sql")
        assertTrue(sql.contains("authn_app_group_members"), "wrong table; sql=$sql")
        assertTrue(sql.contains("sort_order"), "expected sort_order column; sql=$sql")
        // Bind values for the association columns.
        assertTrue(provider.lastBinds.contains(10L), "expected tenantId bind; binds=${provider.lastBinds}")
        assertTrue(provider.lastBinds.contains(1L), "expected groupId bind; binds=${provider.lastBinds}")
        assertTrue(provider.lastBinds.contains(100L), "expected appId bind; binds=${provider.lastBinds}")
        assertTrue(provider.lastBinds.contains(3), "expected sortOrder bind; binds=${provider.lastBinds}")
    }

    @Test
    fun `insert applies default sort order when unset`() {
        val provider = CapturingProvider(table)
        val (repo, _) = newRepo(provider)

        val e = AppGroupMemberEntity(tenantId = 10L, groupId = 1L, appId = 100L)
        repo.insert(e)

        // Entity default sortOrder = 0; should be bound into the INSERT.
        assertTrue(provider.lastBinds.contains(0), "expected default sortOrder=0 bind; binds=${provider.lastBinds}")
    }

    // ----------------------------------------------------------------------
    // softDelete
    // ----------------------------------------------------------------------

    @Test
    fun `softDelete emits UPDATE setting only deleted_at and deleted_by, never hard-delete`() {
        val provider = CapturingProvider(table, updateRows = 1)
        val (repo, _) = newRepo(provider)

        val updated = repo.softDelete(123L, 99L)

        assertEquals(1, updated)
        val sql = provider.lastSql!!
        assertTrue(sql.startsWith("update"), "expected UPDATE; sql=$sql")
        assertTrue(sql.contains("authn_app_group_members"))
        assertTrue(sql.contains("deleted_at"), "must set deleted_at; sql=$sql")
        assertTrue(sql.contains("deleted_by"), "must set deleted_by; sql=$sql")
        assertFalse(sql.contains("delete from"), "softDelete must not hard-delete; sql=$sql")
        assertTrue(sql.contains("deleted_at is null"), "expected idempotency guard; sql=$sql")
        assertTrue(sql.contains("id ="), "expected id filter; sql=$sql")
    }

    @Test
    fun `softDelete returns affected row count`() {
        // e.g. row already deleted -> UPDATE ... WHERE deleted_at IS NULL touches 0 rows.
        val provider = CapturingProvider(table, updateRows = 0)
        val (repo, _) = newRepo(provider)
        assertEquals(0, repo.softDelete(1L, null))
    }

    private companion object {
        // Force a concrete dialect so jOOQ renders portable SQL (no live DB needed).
        @JvmField val SQLDialect_MYSQL: org.jooq.SQLDialect = org.jooq.SQLDialect.MYSQL
    }
}
