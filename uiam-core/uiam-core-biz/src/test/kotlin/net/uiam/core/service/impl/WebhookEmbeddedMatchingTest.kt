package net.uiam.core.service.impl

import org.jooq.SQLDialect
import org.jooq.impl.DSL
import org.jooq.tools.jdbc.MockConnection
import org.jooq.tools.jdbc.MockDataProvider
import org.jooq.tools.jdbc.MockExecuteContext
import org.jooq.tools.jdbc.MockResult
import org.junit.jupiter.api.DisplayName
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertDoesNotThrow
import org.junit.jupiter.api.assertThrows
import net.uiam.core.repository.WebhookRepository
import net.uiam.db.tables.NotifyWebhooks
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.rest.problem.ProblemException
import java.time.Instant
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Webhook 租户级事件匹配 + 事件名校验测试（Task 4，嵌入式单租户前置修复）。
 *
 * 两个在所有部署形态下都成立的契约修复：
 * 1. 租户级订阅（space_id = 0）必须能收到以具体 space 发布的事件——
 *    [WebhookRepository.findActiveByEvent] 对非零 spaceId 匹配 `space_id IN (0, spaceId)`；
 * 2. 真实事件名含连字符（如 agent.aic-revoked）不得被 [WebhookServiceImpl.validateEvents] 拒绝。
 *
 * MockConnection 驱动真实 jOOQ 渲染路径断言 WHERE 谓词与绑定（同 MembershipSpaceFilterRepositoryTest）。
 *
 * **DB coverage gap:** 不在真实 MySQL/PostgreSQL 上执行，方言语义未在此验证。
 *
 * @author UIAM Team
 * @since 2026-12-07
 */
@DisplayName("Webhook 租户级事件匹配与事件名校验")
class WebhookEmbeddedMatchingTest {

    private val w = NotifyWebhooks.NOTIFY_WEBHOOKS

    private class CapturingProvider(
        /** select 语句返回的行集；null = 空结果（谓词断言路径） */
        private val selectData: org.jooq.Result<org.jooq.Record>? = null
    ) : MockDataProvider {
        var lastSql: String = ""
        var lastBinds: List<Any?> = emptyList()
        private val w = NotifyWebhooks.NOTIFY_WEBHOOKS

        override fun execute(ctx: MockExecuteContext): Array<MockResult> {
            lastSql = ctx.sql().lowercase().replace("`", "")
            lastBinds = ctx.bindings()?.toList().orEmpty()
            val dsl = DSL.using(SQLDialect.MYSQL)
            val sqlLower = ctx.sql().trim().lowercase()
            return if (sqlLower.startsWith("select")) {
                arrayOf(
                    if (selectData != null) MockResult(selectData.size, selectData)
                    else MockResult(0, dsl.newResult(*w.fields()))
                )
            } else {
                arrayOf(MockResult(1, null))
            }
        }
    }

    private fun newRepo(provider: CapturingProvider): WebhookRepository =
        WebhookRepository(
            DSL.using(MockConnection(provider), SQLDialect.MYSQL),
            SnowflakeIdGenerator(1, Instant.parse("2026-01-01T00:00:00Z"))
        )

    private fun newService(): WebhookServiceImpl =
        WebhookServiceImpl(
            WebhookRepository(DSL.using(SQLDialect.MYSQL), SnowflakeIdGenerator(1, Instant.parse("2026-01-01T00:00:00Z")))
        )

    // ================================ validateEvents ================================

    @Test
    fun `validateEvents accepts hyphenated agent events and rejects wildcards`() {
        val service = newService()
        assertDoesNotThrow {
            service.validateEvents(listOf("user.disabled", "agent.suspended", "agent.approval.decided", "agent.aic-revoked"))
        }
        assertThrows<ProblemException> { service.validateEvents(listOf("agent.*")) }
    }

    @Test
    fun `validateEvents rejects clearly malformed names`() {
        val service = newService()
        assertThrows<ProblemException> { service.validateEvents(listOf("Agent.Created")) }
        assertThrows<ProblemException> { service.validateEvents(listOf("-agent.created")) }
    }

    // ================================ findActiveByEvent ================================

    @Test
    fun `findActiveByEvent matches space_id 0 tenant-wide webhook when event carries non-zero spaceId`() {
        val provider = CapturingProvider()
        newRepo(provider).findActiveByEvent(100L, 7L, "user.disabled")
        val sql = provider.lastSql
        assertTrue("space_id in (?, ?)" in sql, "非零 spaceId 应匹配 IN (0, spaceId): $sql")
        assertTrue("space_id =" !in sql, "非零 spaceId 不应走精确等值: $sql")
        assertTrue(0L in provider.lastBinds && 7L in provider.lastBinds, "应同时绑定 0 与具体 space: binds=${provider.lastBinds}")
        assertTrue("deleted_at is null" in sql, "软删基线恒在: $sql")
        assertTrue("tenant_id = ?" in sql, "租户基线恒在: $sql")
        assertTrue("status = ?" in sql, "活跃状态基线恒在: $sql")
        assertTrue(100L in provider.lastBinds, "租户应绑定: binds=${provider.lastBinds}")
    }

    @Test
    fun `findActiveByEvent with spaceId 0 keeps exact space_id eq 0`() {
        val provider = CapturingProvider()
        newRepo(provider).findActiveByEvent(100L, 0L, "user.disabled")
        val sql = provider.lastSql
        assertTrue("space_id = ?" in sql, "spaceId=0 应保持精确等值: $sql")
        assertTrue("space_id in" !in sql, "spaceId=0 不应引入 IN 谓词: $sql")
        assertTrue(0L in provider.lastBinds, "应绑定 0: binds=${provider.lastBinds}")
    }

    // ================================ findByTenantAndName ================================

    @Test
    fun `findByTenantAndName pins tenant space name and non-deleted predicates`() {
        val provider = CapturingProvider()
        val found = newRepo(provider).findByTenantAndName(100L, 7L, "embedded-bootstrap")
        assertNull(found, "空结果应返回 null（幂等 upsert 判存入口）")
        val sql = provider.lastSql
        assertTrue("deleted_at is null" in sql, "软删基线恒在: $sql")
        assertTrue("tenant_id = ?" in sql, "租户谓词恒在: $sql")
        assertTrue("space_id = ?" in sql, "space 谓词恒在: $sql")
        assertTrue("name = ?" in sql, "name 谓词恒在: $sql")
        assertTrue(100L in provider.lastBinds && 7L in provider.lastBinds, "scope 应绑定: binds=${provider.lastBinds}")
        assertTrue("embedded-bootstrap" in provider.lastBinds, "name 应绑定: binds=${provider.lastBinds}")
    }

    @Test
    fun `findByTenantAndName answers duplicate-name rows without throwing`() {
        // (tenant_id, space_id, name) 无唯一约束，create 路径也不查重：同名单是可达数据态，
        // 判存入口必须取任意一行回答存在性，而不是抛 jOOQ InvalidResultException
        val dsl = DSL.using(SQLDialect.MYSQL)
        val rows = dsl.newResult(*w.fields())
        rows.add(duplicateNameRecord(dsl, 11L))
        rows.add(duplicateNameRecord(dsl, 22L))
        val provider = CapturingProvider(rows)

        val found = newRepo(provider).findByTenantAndName(100L, 7L, "embedded-bootstrap")

        assertTrue(found != null, "两行同名单应返回一行而非抛异常")
        assertTrue(found.id == 11L || found.id == 22L, "应返回重复行之一的实体: id=${found.id}")
        assertTrue("limit" in provider.lastSql, "截断应下推到 DB（limit 1）: ${provider.lastSql}")
    }

    private fun duplicateNameRecord(dsl: org.jooq.DSLContext, id: Long): org.jooq.Record {
        val r = dsl.newRecord(*w.fields())
        r.setValue(w.ID, id)
        r.setValue(w.TENANT_ID, 100L)
        r.setValue(w.SPACE_ID, 7L)
        r.setValue(w.NAME, "embedded-bootstrap")
        r.setValue(w.URL, "https://example.com/hook")
        return r
    }
}
