package net.uiam.core.repository

import org.jooq.SQLDialect
import org.jooq.impl.DSL
import org.jooq.tools.jdbc.MockConnection
import org.jooq.tools.jdbc.MockExecuteContext
import org.jooq.tools.jdbc.MockResult
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import net.uiam.core.context.RequestContext
import net.uiam.db.tables.IdentitySourceSyncTasks
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import java.time.Instant
import java.time.OffsetDateTime
import java.time.ZoneOffset
import kotlin.test.AfterTest

/**
 * [IdentitySourceSyncTaskRepository] 渲染/绑定测试（MockConnection 驱动真实 jOOQ 渲染路径）。
 *
 * 锁住 updateStatus 的条件盖写契约（同步管线生命周期依赖）：
 * - startedAt = null 不得盖写 started_at（succeeded 终态必须保留 running 阶段的开始时间）；
 * - finishedAt = null 不得盖写 finished_at；
 * - 非 null 值正常盖写对应列。
 * 每个用例在 POSTGRES 与 MYSQL 双方言下各渲染一次，断言 SQL 一致（双库硬规则）。
 *
 * @author UIAM Team
 * @since 1.0.0
 */
class IdentitySourceSyncTaskRepositoryTest {

    private val t = IdentitySourceSyncTasks.IDENTITY_SOURCE_SYNC_TASKS
    private val now: OffsetDateTime = OffsetDateTime.of(2026, 12, 6, 8, 0, 0, 0, ZoneOffset.UTC)

    /** 捕获最后执行的 SQL 与绑定。 */
    private class Capture : org.jooq.tools.jdbc.MockDataProvider {
        var lastSql: String = ""
        var lastBinds: List<Any?> = emptyList()

        override fun execute(ctx: MockExecuteContext): Array<MockResult> {
            lastSql = ctx.sql().lowercase().replace("`", "")
            lastBinds = ctx.bindings()?.toList().orEmpty()
            return if (lastSql.trimStart().startsWith("select")) {
                arrayOf(MockResult(0, DSL.using(SQLDialect.POSTGRES).newResult(*IdentitySourceSyncTasks.IDENTITY_SOURCE_SYNC_TASKS.fields())))
            } else {
                arrayOf(MockResult(1, null))
            }
        }
    }

    private fun repo(capture: Capture, dialect: SQLDialect): IdentitySourceSyncTaskRepository =
        IdentitySourceSyncTaskRepository(
            DSL.using(MockConnection(capture), dialect),
            SnowflakeIdGenerator(1, Instant.parse("2026-01-01T00:00:00Z")),
        )

    /** 同一动作在 PG / MYSQL 双方言下各渲染一次，断言 SQL 归一后一致，返回 PG capture。 */
    private fun bothDialects(action: (IdentitySourceSyncTaskRepository) -> Unit): Capture {
        val pg = Capture()
        val mysql = Capture()
        action(repo(pg, SQLDialect.POSTGRES))
        action(repo(mysql, SQLDialect.MYSQL))
        assertEquals(normalize(pg.lastSql), normalize(mysql.lastSql), "PG/MySQL 渲染必须一致（双库硬规则）")
        return pg
    }

    /** 归一双方言渲染差异，规则与 IdentitySourceBindingRepositoryTest.normalize 相同。 */
    private fun normalize(sql: String): String = sql
        .lowercase()
        .replace("`", "")
        .replace("\"", "")
        .replace(Regex("cast\\(\\? as [a-z0-9()]+\\)"), "?")
        .replace(Regex("fetch next \\? rows only"), "limit ?")
        .replace(Regex("[a-z0-9_]+\\."), "")
        .trimEnd()
        .removeSuffix(")")

    @AfterTest
    fun cleanup() {
        RequestContext.clear()
    }

    @Test
    fun `updateStatus with null startedAt keeps the running start time`() {
        RequestContext.setTenant(1L, "t")
        val pg = bothDialects { r -> r.updateStatus(101L, "succeeded", startedAt = null, finishedAt = now) }

        val sql = normalize(pg.lastSql)
        assertTrue(sql.startsWith("update identity_source_sync_tasks"), sql)
        assertTrue(sql.contains("finished_at = ?"), sql)
        assertFalse(sql.contains("started_at = ?"), "null startedAt 不得盖写 started_at：$sql")
        assertEquals("succeeded", pg.lastBinds[0])
    }

    @Test
    fun `updateStatus with non-null startedAt sets it`() {
        RequestContext.setTenant(1L, "t")
        val pg = bothDialects { r -> r.updateStatus(101L, "running", startedAt = now, finishedAt = null) }

        val sql = normalize(pg.lastSql)
        assertTrue(sql.contains("started_at = ?"), sql)
        assertFalse(sql.contains("finished_at = ?"), "null finishedAt 不得盖写 finished_at：$sql")
        assertTrue(
            pg.lastBinds.contains(java.sql.Timestamp.valueOf(now.toLocalDateTime())),
            "started_at 必须绑定传入时间 binds=${pg.lastBinds}",
        )
    }

    @Test
    fun `updateStatus with both timestamps writes both columns`() {
        RequestContext.setTenant(1L, "t")
        val pg = bothDialects { r -> r.updateStatus(101L, "failed", startedAt = now, finishedAt = now) }

        val sql = normalize(pg.lastSql)
        assertTrue(sql.contains("started_at = ?"), sql)
        assertTrue(sql.contains("finished_at = ?"), sql)
        assertEquals("failed", pg.lastBinds[0])
    }
}
