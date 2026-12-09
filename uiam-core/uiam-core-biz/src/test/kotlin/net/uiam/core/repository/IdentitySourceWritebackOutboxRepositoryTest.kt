package net.uiam.core.repository

import org.jooq.SQLDialect
import org.jooq.impl.DSL
import org.jooq.tools.jdbc.MockConnection
import org.jooq.tools.jdbc.MockExecuteContext
import org.jooq.tools.jdbc.MockResult
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.IdentitySourceWritebackOutboxEntity
import net.uiam.core.domain.enums.bridge.BridgeEntityType
import net.uiam.core.domain.enums.bridge.BridgeWritebackOperation
import net.uiam.db.tables.IdentitySourceWritebackOutbox
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import java.time.Instant
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset
import kotlin.test.AfterTest

/**
 * [IdentitySourceWritebackOutboxRepository] 渲染/绑定测试（MockConnection 驱动真实 jOOQ 渲染路径）。
 *
 * 锁住中继认领协议（Task 10 多节点防重）：
 * - `claimDue` 单条条件 UPDATE 原子认领（pending/sending 且到期 → sending + 租约）；
 * - `findDue` 返回 pending 到期行 + 租约过期的 sending 行（崩溃自愈）；
 * - `markDelivered` / `markRetry` / `markDeadLetter` / `updateExternalId` 按 id 定点更新。
 * 每个用例在 POSTGRES 与 MYSQL 双方言下各渲染一次，断言 SQL 一致（双库硬规则）。
 *
 * **DB coverage gap:** 真实双库执行（认领竞态、JSON/JSONB 行为）由后续集成测试兜底。
 *
 * @author UIAM Team
 * @since 1.0.0
 */
class IdentitySourceWritebackOutboxRepositoryTest {

    private val t = IdentitySourceWritebackOutbox.IDENTITY_SOURCE_WRITEBACK_OUTBOX
    private val now: OffsetDateTime = OffsetDateTime.of(2026, 12, 6, 8, 0, 0, 0, ZoneOffset.UTC)
    private val lease: OffsetDateTime = OffsetDateTime.of(2026, 12, 6, 8, 2, 0, 0, ZoneOffset.UTC)

    /** 捕获最后执行的 SQL 与绑定；cannedRow 非空时对 select 返回该单行。 */
    private class Capture : org.jooq.tools.jdbc.MockDataProvider {
        var lastSql: String = ""
        var lastBinds: List<Any?> = emptyList()
        var cannedRow: org.jooq.Result<org.jooq.Record>? = null

        override fun execute(ctx: MockExecuteContext): Array<MockResult> {
            lastSql = ctx.sql().lowercase().replace("`", "")
            lastBinds = ctx.bindings()?.toList().orEmpty()
            cannedRow?.let {
                return arrayOf(MockResult(1, it))
            }
            return if (lastSql.trimStart().startsWith("select")) {
                arrayOf(MockResult(0, DSL.using(SQLDialect.POSTGRES).newResult(*IdentitySourceWritebackOutbox.IDENTITY_SOURCE_WRITEBACK_OUTBOX.fields())))
            } else {
                arrayOf(MockResult(1, null))
            }
        }
    }

    private fun repo(capture: Capture, dialect: SQLDialect): IdentitySourceWritebackOutboxRepository =
        IdentitySourceWritebackOutboxRepository(
            DSL.using(MockConnection(capture), dialect),
            SnowflakeIdGenerator(1, Instant.parse("2026-01-01T00:00:00Z")),
        )

    /** 同一动作在 PG / MYSQL 双方言下各渲染一次，断言 SQL 与绑定一致，返回 PG capture。 */
    private fun bothDialects(action: (IdentitySourceWritebackOutboxRepository) -> Unit): Capture {
        val pg = Capture()
        val mysql = Capture()
        action(repo(pg, SQLDialect.POSTGRES))
        action(repo(mysql, SQLDialect.MYSQL))
        assertEquals(normalize(pg.lastSql), normalize(mysql.lastSql), "PG/MySQL 渲染必须一致（双库硬规则）")
        assertEquals(normalizedBinds(pg.lastBinds), normalizedBinds(mysql.lastBinds), "PG/MySQL 绑定必须一致（双库硬规则）")
        return pg
    }

    private fun normalizedBinds(binds: List<Any?>): List<Any?> = binds.map {
        when (it) {
            is java.sql.Timestamp, is LocalDateTime, is OffsetDateTime, is Instant -> "<timestamp>"
            else -> it
        }
    }

    /** 归一双方言渲染差异，规则与 IdentitySourceBindingRepositoryTest.normalize 相同。
     * cast 类型名用不含 `)` 的字符类（贪婪版会把 or 组的收括号一并吞掉）。 */
    private fun normalize(sql: String): String = sql
        .lowercase()
        .replace("`", "")
        .replace("\"", "")
        .replace(Regex("cast\\(\\? as [a-z ]+?(\\(\\d+\\))?\\)"), "?")
        .replace(Regex("fetch next \\? rows only"), "limit ?")
        .replace(Regex("[a-z0-9_]+\\."), "")
        .trimEnd()
        .removeSuffix(")")

    private fun entity() = IdentitySourceWritebackOutboxEntity(
        id = 501L,
        uuid = "01980000-0000-7000-8000-00000000ee01",
        tenantId = 1L,
        sourceId = 5L,
        entityType = BridgeEntityType.USER,
        operation = BridgeWritebackOperation.UPSERT,
        externalId = "EMP_1001",
        internalId = 2001L,
        payloadJson = """{"enc":"enc:v1:ciphertext"}""",
        status = IdentitySourceWritebackOutboxRepository.STATUS_PENDING,
        retryCount = 0,
        nextRetryAt = now,
        lastError = null,
        createdAt = now,
        updatedAt = now,
    )

    @AfterTest
    fun cleanup() {
        RequestContext.clear()
    }

    // ================================ 写侧 ================================

    @Test
    fun `insert binds every column including the wrapped payload json`() {
        RequestContext.setTenant(1L, "t")
        val pg = bothDialects { r -> r.insert(entity()) }

        val sql = normalize(pg.lastSql)
        assertTrue(sql.startsWith("insert into identity_source_writeback_outbox"), sql)
        val binds = pg.lastBinds
        // 列序 = 表字段序：id, uuid, tenant_id, source_id, entity_type, operation,
        // external_id, internal_id, payload_json, status, retry_count, next_retry_at,
        // last_error, created_at, updated_at
        assertEquals(15, binds.size, "insert 必须绑定全部 15 列 binds=$binds")
        assertEquals(501L, binds[0])
        assertEquals("01980000-0000-7000-8000-00000000ee01", binds[1])
        assertEquals(1L, binds[2])
        assertEquals(5L, binds[3])
        assertEquals("user", binds[4])
        assertEquals("upsert", binds[5])
        assertEquals("EMP_1001", binds[6])
        assertEquals(2001L, binds[7])
        assertEquals("""{"enc":"enc:v1:ciphertext"}""", binds[8])
        assertEquals("pending", binds[9])
        assertEquals(0, binds[10])
        assertEquals(java.sql.Timestamp.valueOf(now.toLocalDateTime()), binds[13])
    }

    @Test
    fun `insert fills missing identity and timestamps via snowflake and uuidv7`() {
        val capture = Capture()
        repo(capture, SQLDialect.POSTGRES).insert(IdentitySourceWritebackOutboxEntity(tenantId = 1L))

        val binds = capture.lastBinds
        assertNotNull(binds[0], "缺失 id 应由雪花补齐")
        assertNotNull(binds[1], "缺失 uuid 应由 UUIDv7 补齐")
        assertEquals(IdentitySourceWritebackOutboxRepository.STATUS_PENDING, binds[9], "缺失 status 应回落 pending")
    }

    // ================================ 认领协议（多节点防重） ================================

    @Test
    fun `claimDue atomically claims a due row with a sending lease`() {
        RequestContext.setTenant(1L, "t")
        val pg = bothDialects { r -> r.claimDue(501L, lease) }

        val sql = normalize(pg.lastSql)
        assertTrue(sql.startsWith("update identity_source_writeback_outbox"), sql)
        assertTrue(sql.contains("status = ?"), sql)
        assertTrue(sql.contains("next_retry_at = ?"), sql)
        assertTrue(sql.contains("status in (?, ?)"), sql)
        assertTrue(sql.contains("next_retry_at is null or next_retry_at <= ?"), sql)
        assertTrue(sql.contains("tenant_id = ?"), sql)
        val binds = pg.lastBinds
        assertEquals(IdentitySourceWritebackOutboxRepository.STATUS_SENDING, binds[0], "认领即置 sending")
        assertEquals("pending", binds[4], "认领候选 = pending")
        assertEquals(IdentitySourceWritebackOutboxRepository.STATUS_SENDING, binds[5], "认领候选 = 租约过期的 sending（崩溃自愈）")
        assertEquals(501L, binds[3])
        assertTrue(pg.lastBinds.contains(1L), "租户谓词必须绑定 binds=${pg.lastBinds}")
    }

    @Test
    fun `findDue returns pending rows and lease-expired sending rows`() {
        RequestContext.setTenant(1L, "t")
        val pg = bothDialects { r -> r.findDue(now, 50) }

        val sql = normalize(pg.lastSql)
        assertTrue(sql.startsWith("select"), sql)
        assertTrue(sql.contains("status in (?, ?)"), sql)
        assertTrue(sql.contains("next_retry_at is null or next_retry_at <= ?"), sql)
        assertTrue(sql.contains("order by"), sql)
        assertTrue(sql.contains("limit ?"), sql)
        assertEquals("pending", pg.lastBinds[0])
        assertEquals(IdentitySourceWritebackOutboxRepository.STATUS_SENDING, pg.lastBinds[1], "租约过期的 sending 行也要被找到（崩溃自愈）")
        assertEquals(java.sql.Timestamp.valueOf(now.toLocalDateTime()), pg.lastBinds[2])
        assertEquals(50L, pg.lastBinds[4])
        assertTrue(pg.lastBinds.contains(1L), "租户谓词必须绑定 binds=${pg.lastBinds}")
    }

    // ================================ 定点更新 ================================

    @Test
    fun `deferDue pushes next retry back without consuming a retry`() {
        RequestContext.setTenant(1L, "t")
        val pg = bothDialects { r -> r.deferDue(501L, lease) }

        val sql = normalize(pg.lastSql)
        assertTrue(sql.startsWith("update identity_source_writeback_outbox"), sql)
        assertTrue(sql.contains("set next_retry_at = ?, updated_at = ?"), sql)
        assertTrue(!sql.contains("retry_count"), "暂缓不得消耗重试计数：$sql")
        assertTrue(!sql.contains("last_error"), "暂缓不得改写 last_error：$sql")
        assertTrue(!sql.contains("status in"), sql)
        assertTrue(sql.contains("status = ?"), sql)
        assertEquals(java.sql.Timestamp.valueOf(lease.toLocalDateTime()), pg.lastBinds[0])
        assertEquals(501L, pg.lastBinds[2])
        assertEquals(IdentitySourceWritebackOutboxRepository.STATUS_PENDING, pg.lastBinds[3], "暂缓只作用于 pending 行（认领不被暂缓触碰）")
        assertTrue(pg.lastBinds.contains(1L), "租户谓词必须绑定 binds=${pg.lastBinds}")
    }

    @Test
    fun `markDelivered sets sent by id`() {
        RequestContext.setTenant(1L, "t")
        val pg = bothDialects { r -> r.markDelivered(501L) }

        val sql = normalize(pg.lastSql)
        assertTrue(sql.startsWith("update identity_source_writeback_outbox"), sql)
        assertTrue(sql.contains("status = ?"), sql)
        assertEquals(IdentitySourceWritebackOutboxRepository.STATUS_SENT, pg.lastBinds[0])
        assertEquals(501L, pg.lastBinds[2])
    }

    @Test
    fun `markRetry reschedules with count error and backoff`() {
        RequestContext.setTenant(1L, "t")
        val pg = bothDialects { r -> r.markRetry(501L, 3, lease, "adapter 报错") }

        val sql = normalize(pg.lastSql)
        assertTrue(sql.contains("status = ?"), sql)
        assertTrue(sql.contains("retry_count = ?"), sql)
        assertTrue(sql.contains("next_retry_at = ?"), sql)
        assertTrue(sql.contains("last_error = ?"), sql)
        assertEquals(IdentitySourceWritebackOutboxRepository.STATUS_PENDING, pg.lastBinds[0])
        assertEquals(3, pg.lastBinds[1])
        assertEquals(java.sql.Timestamp.valueOf(lease.toLocalDateTime()), pg.lastBinds[2])
        assertEquals("adapter 报错", pg.lastBinds[3])
        assertEquals(501L, pg.lastBinds[5], "SET 尾部 updated_at 后的 where id 绑定")
    }

    @Test
    fun `markDeadLetter sets dead with the last error`() {
        RequestContext.setTenant(1L, "t")
        val pg = bothDialects { r -> r.markDeadLetter(501L, "adapter 报错") }

        val sql = normalize(pg.lastSql)
        assertTrue(sql.contains("status = ?"), sql)
        assertTrue(sql.contains("last_error = ?"), sql)
        assertEquals(IdentitySourceWritebackOutboxRepository.STATUS_DEAD, pg.lastBinds[0])
        assertEquals("adapter 报错", pg.lastBinds[1])
        assertEquals(501L, pg.lastBinds[3], "SET 尾部 updated_at 后的 where id 绑定")
    }

    @Test
    fun `updateExternalId backfills the external id by id`() {
        RequestContext.setTenant(1L, "t")
        val pg = bothDialects { r -> r.updateExternalId(501L, "EMP_NEW") }

        assertTrue(normalize(pg.lastSql).contains("external_id = ?"), pg.lastSql)
        assertEquals("EMP_NEW", pg.lastBinds[0])
        assertEquals(501L, pg.lastBinds[2])
    }

    // ================================ 读侧 ================================

    @Test
    fun `read maps every column into the entity`() {
        val dsl = DSL.using(SQLDialect.POSTGRES)
        val result = dsl.newResult(*t.fields())
        val record = dsl.newRecord(*t.fields())
        record.set(t.ID, 501L)
        record.set(t.UUID, "01980000-0000-7000-8000-00000000ee01")
        record.set(t.TENANT_ID, 1L)
        record.set(t.SOURCE_ID, 5L)
        record.set(t.ENTITY_TYPE, "user")
        record.set(t.OPERATION, "disable")
        record.set(t.EXTERNAL_ID, "EMP_1001")
        record.set(t.INTERNAL_ID, 2001L)
        record.set(t.PAYLOAD_JSON, """{"enc":"x"}""")
        record.set(t.STATUS, "sending")
        record.set(t.RETRY_COUNT, 2)
        record.set(t.NEXT_RETRY_AT, now.toLocalDateTime())
        record.set(t.LAST_ERROR, "boom")
        record.set(t.CREATED_AT, now.toLocalDateTime())
        record.set(t.UPDATED_AT, now.toLocalDateTime())
        result.add(record)

        val capture = Capture().apply { cannedRow = result }
        val loaded = requireNotNull(
            repo(capture, SQLDialect.POSTGRES).findByUuid("01980000-0000-7000-8000-00000000ee01")
        ) { "canned 行必须映射回实体" }

        assertEquals(501L, loaded.id)
        assertEquals("01980000-0000-7000-8000-00000000ee01", loaded.uuid)
        assertEquals(1L, loaded.tenantId)
        assertEquals(5L, loaded.sourceId)
        assertEquals(BridgeEntityType.USER, loaded.entityType)
        assertEquals(BridgeWritebackOperation.DISABLE, loaded.operation)
        assertEquals("EMP_1001", loaded.externalId)
        assertEquals(2001L, loaded.internalId)
        assertEquals("""{"enc":"x"}""", loaded.payloadJson)
        assertEquals(IdentitySourceWritebackOutboxRepository.STATUS_SENDING, loaded.status)
        assertEquals(2, loaded.retryCount)
        assertEquals(now, loaded.nextRetryAt)
        assertEquals("boom", loaded.lastError)
    }

    // ================================ 租户谓词 ================================

    @Test
    fun `every statement carries a tenant predicate`() {
        RequestContext.setTenant(1L, "t")

        val statements = mutableListOf<Pair<String, String>>()
        fun capture(label: String, action: (IdentitySourceWritebackOutboxRepository) -> Unit) {
            val c = Capture()
            action(repo(c, SQLDialect.POSTGRES))
            statements += label to normalize(c.lastSql)
        }

        capture("insert") { it.insert(entity()) }
        capture("findByUuid") { it.findByUuid("evt-uuid-1") }
        capture("findDue") { it.findDue(now, 50) }
        capture("claimDue") { it.claimDue(501L, lease) }
        capture("deferDue") { it.deferDue(501L, lease) }
        capture("markDelivered") { it.markDelivered(501L) }
        capture("markRetry") { it.markRetry(501L, 1, lease, "boom") }
        capture("markDeadLetter") { it.markDeadLetter(501L, "boom") }
        capture("updateExternalId") { it.updateExternalId(501L, "EMP_NEW") }

        statements.forEach { (label, sql) ->
            assertTrue(sql.contains("tenant_id"), "$label 缺少租户谓词：$sql")
        }
    }
}
