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
import net.uiam.authz.search.AccessRequestRsqlFilterAdapter
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import java.time.LocalDateTime

/**
 * 访问申请仓储 SQL 形状测试（access-request S7，jOOQ MockConnection，无活库）。
 *
 * 关键形状：插入带 PENDING 与快照列；分页条件带租户谓词（requester/tenant 两面）；
 * 状态迁移 WHERE 守卫 status=PENDING（并发裁定不会被覆盖）。
 */
class AccessRequestRepositoryQueryTest {

    private class CapturingProvider : MockDataProvider {
        val sqls = mutableListOf<String>()

        override fun execute(ctx: MockExecuteContext): Array<MockResult> {
            val sql = ctx.sql().lowercase().replace("`", "")
            sqls.add(sql)
            val dsl = DSL.using(SQLDialect.MYSQL)
            if (sql.startsWith("select count(*)")) {
                val countField = DSL.field("count", Int::class.java)
                val countResult = dsl.newResult(countField)
                val record = dsl.newRecord(countField)
                record.values(0)
                countResult.add(record)
                return arrayOf(MockResult(1, countResult))
            }
            return arrayOf(MockResult(0, dsl.newResult()))
        }
    }

    private fun newRepo(provider: CapturingProvider) =
        AccessRequestRepository(
            DSL.using(MockConnection(provider), SQLDialect.MYSQL),
            Mockito.mock(SnowflakeIdGenerator::class.java)
        )

    private val now = LocalDateTime.of(2026, 9, 13, 12, 0)

    @Test
    fun `insert carries pending status and identity snapshots`() {
        val provider = CapturingProvider()
        val repo = newRepo(provider)

        val created = repo.insert(7L, 9L, "uuid-m9", "alice", 31L, "uuid-r31", "ops", "需要运维角色", now)

        assertEquals(1, provider.sqls.size, "只发一句 insert")
        assertEquals("PENDING", created.status)
        assertEquals("uuid-r31", created.roleUuid)
        assertEquals("uuid-m9", created.requesterMembershipUuid)
        val insert = provider.sqls[0]
        assertTrue(insert.startsWith("insert into"), "实际: $insert")
        assertTrue(insert.contains("status"), "缺状态列: $insert")
        assertTrue(insert.contains("requester_membership_uuid"), "缺申请人 uuid 快照: $insert")
        assertTrue(insert.contains("role_uuid"), "缺角色 uuid 快照: $insert")
        assertTrue(insert.contains("justification"), "缺理由列: $insert")
    }

    @Test
    fun `page queries scope by tenant with pushed filters`() {
        val provider = CapturingProvider()
        val repo = newRepo(provider)

        repo.pageByRequester(7L, 9L, null, AccessRequestRsqlFilterAdapter.sort(null), 1L, 20L)
        repo.pageByTenant(7L, AccessRequestRsqlFilterAdapter.parse("status==PENDING"), AccessRequestRsqlFilterAdapter.sort(null), 1L, 20L)

        val mine = provider.sqls[0]
        val mineData = provider.sqls[1]
        val tenantCount = provider.sqls[2]
        val tenantData = provider.sqls[3]
        assertTrue(mine.contains("authz_access_requests.tenant_id = ?"), "我的申请缺租户谓词: $mine")
        assertTrue(mine.contains("requester_membership_id = ?"), "我的申请缺申请人过滤: $mine")
        assertTrue(tenantCount.contains("authz_access_requests.tenant_id = ?"), "管理面 count 缺租户谓词: $tenantCount")
        assertTrue(tenantCount.contains("status = ?"), "管理面状态筛选未下推: $tenantCount")
        assertTrue(tenantData.contains("status = ?"), "数据查询状态筛选缺失: $tenantData")
        assertTrue(tenantData.contains("limit") && tenantData.contains("offset"), "缺分页子句: $tenantData")
    }

    @Test
    fun `decision update is guarded by pending status`() {
        val provider = CapturingProvider()
        val repo = newRepo(provider)

        repo.updateDecision(1L, "APPROVED", 2L, "bob", "ok", now)

        val update = provider.sqls[0]
        assertTrue(update.startsWith("update"), "实际: $update")
        assertTrue(update.contains("status = ?"), "应写入目标状态: $update")
        assertTrue(update.contains("where") && update.contains("status = ?"), "乐观守卫缺失: $update")
        assertTrue(update.contains("decided_at"), "缺裁定时间: $update")
    }

    @Test
    fun `findByUuid scopes by tenant`() {
        val provider = CapturingProvider()
        val repo = newRepo(provider)

        repo.findByUuid(7L, "req-uuid")

        val sql = provider.sqls[0]
        assertTrue(sql.contains("uuid = ?"), "实际: $sql")
        assertTrue(sql.contains("authz_access_requests.tenant_id = ?"), "缺租户谓词: $sql")
    }
}
