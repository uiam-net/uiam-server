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
import net.uiam.core.domain.entity.IdentitySourceBindingEntity
import net.uiam.core.domain.enums.bridge.BridgeEntityType
import net.uiam.db.tables.IdentitySourceBindings
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import java.time.Instant
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset
import kotlin.test.AfterTest

/**
 * [IdentitySourceBindingRepository] 渲染/绑定测试（MockConnection 驱动真实 jOOQ 渲染路径）。
 *
 * 断言四件事：
 * 1. insert 绑定全部 17 列（含两个待解析外部引用 pending_parent/leader）；
 * 2. setManaged 在 internalIds=null 时更新该源全部绑定（不渲染 internal_id 谓词）；
 * 3. findManagedDirectAssignmentRoleIds 联接 authz_subject_roles（DIRECT + USER + space 谓词）；
 * 4. 每条语句都带租户谓词（tenant_id）。
 *
 * 每个用例在 POSTGRES 与 MYSQL 双方言下各渲染一次，断言 SQL 与绑定一致（双库硬规则）。
 *
 * **DB coverage gap:** 真实双库执行（upsert 冲突、索引行为）由后续集成测试兜底。
 *
 * @author UIAM Team
 * @since 1.0.0
 */
class IdentitySourceBindingRepositoryTest {

    private val t = IdentitySourceBindings.IDENTITY_SOURCE_BINDINGS
    private val now: OffsetDateTime = OffsetDateTime.of(2026, 12, 6, 8, 0, 0, 0, ZoneOffset.UTC)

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
                arrayOf(MockResult(0, DSL.using(SQLDialect.POSTGRES).newResult(*IdentitySourceBindings.IDENTITY_SOURCE_BINDINGS.fields())))
            } else {
                arrayOf(MockResult(1, null))
            }
        }
    }

    private fun repo(capture: Capture, dialect: SQLDialect): IdentitySourceBindingRepository =
        IdentitySourceBindingRepository(
            DSL.using(MockConnection(capture), dialect),
            SnowflakeIdGenerator(1, Instant.parse("2026-01-01T00:00:00Z")),
        )

    /** 同一动作在 PG / MYSQL 双方言下各渲染一次，断言 SQL 与绑定一致，返回双方言 capture。 */
    private fun bothDialects(action: (IdentitySourceBindingRepository) -> Unit): Pair<Capture, Capture> {
        val pg = Capture()
        val mysql = Capture()
        action(repo(pg, SQLDialect.POSTGRES))
        action(repo(mysql, SQLDialect.MYSQL))
        assertEquals(normalize(pg.lastSql), normalize(mysql.lastSql), "PG/MySQL 渲染必须一致（双库硬规则）")
        assertEquals(normalizedBinds(pg.lastBinds), normalizedBinds(mysql.lastBinds), "PG/MySQL 绑定必须一致（双库硬规则）")
        return pg to mysql
    }

    /**
     * 绑定对比归一：审计时间（updated_at 等）由每次调用独立求值，两侧实例必然相差微秒，
     * 只校验"该位置是时间绑定"；其余值（布尔/字符串/数值）必须逐位一致。
     * 确定性时间（如 markSynced 传入的 lastSyncedAt）由各用例单独精确断言。
     */
    private fun normalizedBinds(binds: List<Any?>): List<Any?> = binds.map {
        when (it) {
            // MockExecuteContext 把时间绑定转成 java.sql.Timestamp（Timestamp.toString 带空格）
            is java.sql.Timestamp, is LocalDateTime, is OffsetDateTime, is Instant -> "<timestamp>"
            else -> it
        }
    }

    /**
     * 归一双方言的渲染差异（语义等价的排版差异，非谓词差异）：
     * - PG 引号包裹标识符，MySQL 裸名；
     * - PG `fetch next ? rows only` = MySQL `limit ?`；
     * - PG `cast(? as timestamp(3))` = MySQL 裸 `?`（LocalDateTime 绑定）；
     * - MySQL update SET 列带表前缀，PG 不带。
     */
    private fun normalize(sql: String): String = sql
        .lowercase()
        .replace("`", "")
        .replace("\"", "")
        .replace(Regex("cast\\(\\? as [a-z0-9()]+\\)"), "?")
        .replace(Regex("fetch next \\? rows only"), "limit ?")
        .replace(Regex("[a-z0-9_]+\\."), "")
        .trimEnd()
        .removeSuffix(")")

    private fun entity() = IdentitySourceBindingEntity(
        id = 101L,
        uuid = "bind-uuid-1",
        tenantId = 1L,
        spaceId = 3L,
        sourceId = 5L,
        entityType = BridgeEntityType.USER,
        externalId = "EMP_1001",
        internalId = 2001L,
        managedBySource = true,
        payloadHash = "hash-1",
        pendingParentExternalId = "DEP_9",
        pendingLeaderExternalId = "USR_8",
        lastSyncedAt = now,
        createdBy = 11L,
        updatedBy = 12L,
        createdAt = now,
        updatedAt = now,
    )

    @AfterTest
    fun cleanup() {
        RequestContext.clear()
    }

    // ================================ 写侧 ================================

    @Test
    fun `insert binds every column including both pending refs`() {
        val (pg, _) = bothDialects { r -> r.insert(entity()) }

        val sql = normalize(pg.lastSql)
        assertTrue(sql.startsWith("insert into identity_source_bindings"), sql)
        val binds = pg.lastBinds
        // 列序 = 表字段序：id, uuid, tenant_id, space_id, source_id, entity_type, external_id,
        // internal_id, managed_by_source, payload_hash, pending_parent, pending_leader,
        // last_synced_at, created_by, updated_by, created_at, updated_at
        assertEquals(17, binds.size, "insert 必须绑定全部 17 列 binds=$binds")
        assertEquals(101L, binds[0])
        assertEquals("bind-uuid-1", binds[1])
        assertEquals(1L, binds[2])
        assertEquals(3L, binds[3])
        assertEquals(5L, binds[4])
        assertEquals("user", binds[5])
        assertEquals("EMP_1001", binds[6])
        assertEquals(2001L, binds[7])
        assertEquals(true, binds[8])
        assertEquals("hash-1", binds[9])
        assertEquals("DEP_9", binds[10], "pending_parent_external_id 必须写入")
        assertEquals("USR_8", binds[11], "pending_leader_external_id 必须写入")
        assertEquals(11L, binds[13])
        assertEquals(12L, binds[14])
    }

    @Test
    fun `insert fills missing identity and timestamps via snowflake and uuidv7`() {
        val capture = Capture()
        repo(capture, SQLDialect.POSTGRES).insert(IdentitySourceBindingEntity(tenantId = 1L))

        val binds = capture.lastBinds
        assertNotNull(binds[0], "缺失 id 应由雪花补齐")
        assertNotNull(binds[1], "缺失 uuid 应由 UUIDv7 补齐")
    }

    @Test
    fun `setManaged with null internalIds updates all bindings of the source`() {
        RequestContext.setTenant(1L, "t")
        val (pg, _) = bothDialects { r -> r.setManaged(5L, null, null, false) }

        val sql = normalize(pg.lastSql)
        assertTrue(sql.startsWith("update identity_source_bindings"), sql)
        assertTrue(sql.contains("managed_by_source = ?"), sql)
        assertTrue(!sql.contains("internal_id"), "internalIds=null 时不得渲染 internal_id 谓词：$sql")
        assertEquals(false, pg.lastBinds[0])
        assertEquals(5L, pg.lastBinds[2])
    }

    @Test
    fun `setManaged with entity type and internal ids narrows the where clause`() {
        RequestContext.setTenant(1L, "t")
        val (pg, _) = bothDialects { r -> r.setManaged(5L, BridgeEntityType.USER, listOf(2001L, 2002L), true) }

        val sql = normalize(pg.lastSql)
        assertTrue(sql.contains("entity_type = ?"), sql)
        assertTrue(sql.contains("internal_id in (?, ?)"), sql)
        assertEquals("user", pg.lastBinds[4])
        assertEquals(2001L, pg.lastBinds[5])
        assertEquals(2002L, pg.lastBinds[6])
    }

    @Test
    fun `setPendingRefs writes both pending columns`() {
        RequestContext.setTenant(1L, "t")
        val (pg, _) = bothDialects { r -> r.setPendingRefs(101L, "DEP_NEW", "USR_NEW") }

        val sql = normalize(pg.lastSql)
        assertTrue(sql.contains("pending_parent_external_id = ?"), sql)
        assertTrue(sql.contains("pending_leader_external_id = ?"), sql)
        assertEquals("DEP_NEW", pg.lastBinds[0])
        assertEquals("USR_NEW", pg.lastBinds[1])
        assertEquals(101L, pg.lastBinds[3])
    }

    @Test
    fun `setPendingRefs can clear both pending columns with nulls`() {
        RequestContext.setTenant(1L, "t")
        val (pg, _) = bothDialects { r -> r.setPendingRefs(101L, null, null) }

        assertEquals(null, pg.lastBinds[0])
        assertEquals(null, pg.lastBinds[1])
    }

    @Test
    fun `markSynced writes payload hash and last synced at`() {
        RequestContext.setTenant(1L, "t")
        val (pg, _) = bothDialects { r -> r.markSynced(101L, "hash-2", now) }

        val sql = normalize(pg.lastSql)
        assertTrue(sql.contains("payload_hash = ?"), sql)
        assertTrue(sql.contains("last_synced_at = ?"), sql)
        assertEquals("hash-2", pg.lastBinds[0])
        assertEquals(java.sql.Timestamp.valueOf(now.toLocalDateTime()), pg.lastBinds[1])
        assertEquals(101L, pg.lastBinds[3])
    }

    @Test
    fun `updateInternalId rewires the mapping`() {
        RequestContext.setTenant(1L, "t")
        val (pg, _) = bothDialects { r -> r.updateInternalId(101L, 9999L) }

        assertTrue(normalize(pg.lastSql).contains("internal_id = ?"), pg.lastSql)
        assertEquals(9999L, pg.lastBinds[0])
        assertEquals(101L, pg.lastBinds[2])
    }

    // ================================ 读侧 ================================

    @Test
    fun `findByExternalId filters on source entity type and external id`() {
        RequestContext.setTenant(1L, "t")
        val (pg, _) = bothDialects { r -> r.findByExternalId(5L, BridgeEntityType.USER, "EMP_1001") }

        val sql = normalize(pg.lastSql)
        assertTrue(sql.contains("source_id = ?"), sql)
        assertTrue(sql.contains("entity_type = ?"), sql)
        assertTrue(sql.contains("external_id = ?"), sql)
        assertTrue(sql.contains("tenant_id = ?"), sql)
    }

    @Test
    fun `findManagedInternalIds filters on managed flag and internal id list`() {
        RequestContext.setTenant(1L, "t")
        val (pg, _) = bothDialects { r -> r.findManagedInternalIds(1L, BridgeEntityType.USER, listOf(2001L, 2002L)) }

        val sql = normalize(pg.lastSql)
        assertTrue(sql.contains("managed_by_source = ?"), sql)
        assertTrue(sql.contains("internal_id in (?, ?)"), sql)
        assertTrue(sql.contains("entity_type = ?"), sql)
        assertTrue(pg.lastBinds.contains(1L), "显式租户参数必须绑定 binds=${pg.lastBinds}")
        assertTrue(pg.lastBinds.contains(true), "managed_by_source 必须为 true binds=${pg.lastBinds}")
    }

    @Test
    fun `findBoundInternalIds ignores the managed flag and filters on entity type and internal ids`() {
        RequestContext.setTenant(1L, "t")
        val (pg, _) = bothDialects { r -> r.findBoundInternalIds(1L, BridgeEntityType.ORG, listOf(2001L, 2002L)) }

        val sql = normalize(pg.lastSql)
        assertTrue(sql.startsWith("select"), sql)
        assertTrue(sql.contains("internal_id in (?, ?)"), sql)
        assertTrue(sql.contains("entity_type = ?"), sql)
        assertTrue(!sql.contains("managed_by_source"), "接管冲突判定不看托管位（claimed 绑定同样是绑定）：$sql")
        assertTrue(!sql.contains("source_id"), "租户全域判定，不得渲染 source_id 谓词：$sql")
        assertTrue(pg.lastBinds.contains(1L), "显式租户参数必须绑定 binds=${pg.lastBinds}")
        assertTrue(pg.lastBinds.contains("org"), "binds=${pg.lastBinds}")
        assertTrue(pg.lastBinds.contains(2001L), "binds=${pg.lastBinds}")
        assertTrue(pg.lastBinds.contains(2002L), "binds=${pg.lastBinds}")
    }

    @Test
    fun `findBoundInternalIds with an empty list sends no sql`() {
        val capture = Capture()
        repo(capture, SQLDialect.POSTGRES).findBoundInternalIds(1L, BridgeEntityType.ORG, emptyList())
        assertEquals("", capture.lastSql, "空集合不得发 SQL")
    }

    @Test
    fun `findByInternalIdAcrossSources filters on tenant entity type and single internal id without source`() {
        RequestContext.setTenant(1L, "t")
        val (pg, _) = bothDialects { r -> r.findByInternalIdAcrossSources(1L, BridgeEntityType.USER, 2001L) }

        val sql = normalize(pg.lastSql)
        assertTrue(sql.startsWith("select"), sql)
        assertTrue(sql.contains("entity_type = ?"), sql)
        assertTrue(sql.contains("internal_id = ?"), sql)
        assertTrue(!sql.contains("internal_id in"), "单 id 等值查询，不得渲染 in 谓词：$sql")
        assertTrue(!sql.contains("source_id = ?"), "跨源判定不得渲染 source_id 谓词：$sql")
        // 显式 tenant_id 参数 + 上下文双保险各绑定一次 tenant_id=1
        assertEquals(2, pg.lastBinds.count { it == 1L }, "binds=${pg.lastBinds}")
        assertEquals("user", pg.lastBinds.find { it is String }, "binds=${pg.lastBinds}")
        assertTrue(pg.lastBinds.contains(2001L), "binds=${pg.lastBinds}")
    }

    @Test
    fun `findManagedDirectAssignmentRoleIds joins authz_subject_roles on DIRECT user rows`() {
        RequestContext.setTenant(7L, "t")
        val (pg, _) = bothDialects { r -> r.findManagedDirectAssignmentRoleIds(7L, 42L, 3L) }

        val sql = normalize(pg.lastSql)
        assertTrue(sql.contains("identity_source_bindings"), sql)
        assertTrue(sql.contains("authz_subject_roles"), sql)
        assertTrue(sql.contains("join"), sql)
        assertTrue(sql.contains("source_type = ?"), sql)
        assertTrue(sql.contains("subject_type = ?"), sql)
        assertTrue(sql.contains("subject_id = ?"), sql)
        assertTrue(sql.contains("space_id = ?"), sql)
        // 绑定必须覆盖：租户 7 / role_assignment / managed / USER / membership 42 / DIRECT / space 3
        assertTrue(pg.lastBinds.contains(7L), "binds=${pg.lastBinds}")
        assertTrue(pg.lastBinds.contains("role_assignment"), "binds=${pg.lastBinds}")
        assertTrue(pg.lastBinds.contains(true), "binds=${pg.lastBinds}")
        assertTrue(pg.lastBinds.contains("USER"), "binds=${pg.lastBinds}")
        assertTrue(pg.lastBinds.contains(42L), "binds=${pg.lastBinds}")
        assertTrue(pg.lastBinds.contains("DIRECT"), "binds=${pg.lastBinds}")
        assertTrue(pg.lastBinds.contains(3L), "binds=${pg.lastBinds}")
    }

    @Test
    fun `findManagedDirectAssignmentRoleIds without space matches null space rows`() {
        RequestContext.setTenant(7L, "t")
        val (pg, _) = bothDialects { r -> r.findManagedDirectAssignmentRoleIds(7L, 42L, null) }

        assertTrue(normalize(pg.lastSql).contains("space_id is null"), pg.lastSql)
        assertTrue(!pg.lastBinds.contains(3L), "null space 不得绑定空间参数 binds=${pg.lastBinds}")
    }

    @Test
    fun `listWithPendingRefs returns rows with either pending ref`() {
        RequestContext.setTenant(1L, "t")
        val (pg, _) = bothDialects { r -> r.listWithPendingRefs(5L, BridgeEntityType.ORG) }

        val sql = normalize(pg.lastSql)
        assertTrue(sql.contains("pending_parent_external_id is not null"), sql)
        assertTrue(sql.contains("pending_leader_external_id is not null"), sql)
        assertTrue(sql.contains("or"), sql)
        assertTrue(pg.lastBinds.contains("org"), "binds=${pg.lastBinds}")
    }

    @Test
    fun `findExternalIds maps internal ids to external ids`() {
        RequestContext.setTenant(1L, "t")
        val (pg, _) = bothDialects { r -> r.findExternalIds(5L, BridgeEntityType.USER, listOf(2001L, 2002L)) }

        val sql = normalize(pg.lastSql)
        assertTrue(sql.contains("internal_id in (?, ?)"), sql)
        assertTrue(sql.contains("external_id"), sql)
    }

    @Test
    fun `empty internal id collections short circuit without sql`() {
        RequestContext.setTenant(1L, "t")
        val capture = Capture()
        repo(capture, SQLDialect.POSTGRES).findManagedInternalIds(1L, BridgeEntityType.USER, emptyList())
        assertEquals("", capture.lastSql, "空集合不得发 SQL")
    }

    @Test
    fun `read maps every column into the entity`() {
        val dsl = DSL.using(SQLDialect.POSTGRES)
        val result = dsl.newResult(*t.fields())
        val record = dsl.newRecord(*t.fields())
        record.set(t.ID, 101L)
        record.set(t.UUID, "bind-uuid-1")
        record.set(t.TENANT_ID, 1L)
        record.set(t.SPACE_ID, 3L)
        record.set(t.SOURCE_ID, 5L)
        record.set(t.ENTITY_TYPE, "role_assignment")
        record.set(t.EXTERNAL_ID, "RA_77")
        record.set(t.INTERNAL_ID, 2001L)
        record.set(t.MANAGED_BY_SOURCE, false)
        record.set(t.PAYLOAD_HASH, "hash-9")
        record.set(t.PENDING_PARENT_EXTERNAL_ID, "DEP_P")
        record.set(t.PENDING_LEADER_EXTERNAL_ID, "USR_L")
        record.set(t.LAST_SYNCED_AT, now.toLocalDateTime())
        record.set(t.CREATED_BY, 11L)
        record.set(t.UPDATED_BY, 12L)
        record.set(t.CREATED_AT, now.toLocalDateTime())
        record.set(t.UPDATED_AT, now.toLocalDateTime())
        result.add(record)

        val capture = Capture().apply { cannedRow = result }
        val loaded = requireNotNull(
            repo(capture, SQLDialect.POSTGRES).findByExternalId(5L, BridgeEntityType.ROLE_ASSIGNMENT, "RA_77")
        ) { "canned 行必须映射回实体" }

        assertEquals(101L, loaded.id)
        assertEquals("bind-uuid-1", loaded.uuid)
        assertEquals(1L, loaded.tenantId)
        assertEquals(3L, loaded.spaceId)
        assertEquals(5L, loaded.sourceId)
        assertEquals(BridgeEntityType.ROLE_ASSIGNMENT, loaded.entityType)
        assertEquals("RA_77", loaded.externalId)
        assertEquals(2001L, loaded.internalId)
        assertEquals(false, loaded.managedBySource)
        assertEquals("hash-9", loaded.payloadHash)
        assertEquals("DEP_P", loaded.pendingParentExternalId)
        assertEquals("USR_L", loaded.pendingLeaderExternalId)
        assertEquals(now, loaded.lastSyncedAt)
        assertEquals(11L, loaded.createdBy)
    }

    // ================================ 租户谓词 ================================

    @Test
    fun `every statement carries a tenant predicate`() {
        RequestContext.setTenant(1L, "t")

        val statements = mutableListOf<Pair<String, String>>()
        fun capture(label: String, action: (IdentitySourceBindingRepository) -> Unit) {
            val c = Capture()
            action(repo(c, SQLDialect.POSTGRES))
            statements += label to normalize(c.lastSql)
        }

        capture("findByExternalId") { it.findByExternalId(5L, BridgeEntityType.USER, "EMP_1001") }
        capture("findByInternalIds") { it.findByInternalIds(5L, BridgeEntityType.USER, listOf(2001L)) }
        capture("findManagedInternalIds") { it.findManagedInternalIds(1L, BridgeEntityType.USER, listOf(2001L)) }
        capture("findManagedDirectAssignmentRoleIds") { it.findManagedDirectAssignmentRoleIds(1L, 42L, 3L) }
        capture("insert") { it.insert(entity()) }
        capture("markSynced") { it.markSynced(101L, "hash-2", now) }
        capture("updateInternalId") { it.updateInternalId(101L, 9999L) }
        capture("setManaged-all") { it.setManaged(5L, null, null, true) }
        capture("setManaged-narrow") { it.setManaged(5L, BridgeEntityType.USER, listOf(2001L), true) }
        capture("setPendingRefs") { it.setPendingRefs(101L, "P", "L") }
        capture("listWithPendingRefs") { it.listWithPendingRefs(5L, BridgeEntityType.ORG) }
        capture("findExternalIds") { it.findExternalIds(5L, BridgeEntityType.USER, listOf(2001L)) }

        statements.forEach { (label, sql) ->
            assertTrue(sql.contains("tenant_id"), "$label 缺少租户谓词：$sql")
        }
    }
}
