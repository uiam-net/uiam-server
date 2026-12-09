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
import net.uiam.authz.domain.enums.PermissionUsageStatusEnum
import java.time.LocalDateTime

/**
 * 权限使用分析仓储 SQL 形状测试（permission-usage-analysis S5，jOOQ MockConnection，无活库）。
 *
 * 关键形状：
 * 1. 聚合收进派生表并按 (method, path) 分组，外层 LEFT JOIN 精确等值连接（S4 绑定口径）；
 * 2. usage/role 两个子查询都必须带显式租户谓词（跨租户隔离回归）；
 * 3. 状态筛选下推到外层 WHERE（分页正确性）；
 * 4. 未归因计数 = distinct(method,path) + not exists 绑定匹配。
 */
class PermissionUsageAnalysisRepositoryQueryTest {

    private class CapturingProvider : MockDataProvider {
        val sqls = mutableListOf<String>()

        override fun execute(ctx: MockExecuteContext): Array<MockResult> {
            val sql = ctx.sql().lowercase().replace("`", "")
            sqls.add(sql)
            val dsl = DSL.using(SQLDialect.MYSQL)
            // fetchCount 包一层 select count(*)；数据查询（外层含派生表）返回空结果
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

    private fun newRepo(provider: CapturingProvider): PermissionUsageAnalysisRepository {
        val dsl: DSLContext = DSL.using(MockConnection(provider), SQLDialect.MYSQL)
        return PermissionUsageAnalysisRepository(dsl)
    }

    private val since = LocalDateTime.of(2026, 9, 1, 0, 0)

    @Test
    fun `analysis query joins aggregated derived tables on binding key`() {
        val provider = CapturingProvider()
        val repo = newRepo(provider)

        val page = repo.pagePermissionUsageAnalysis(7L, since, null, 1L, 20L)

        assertEquals(0L, page.pagination.total)
        assertEquals(2, provider.sqls.size, "count + data 两句")
        val count = provider.sqls[0]
        val data = provider.sqls[1]

        // 两句共享同一形状：派生表聚合 + join + 租户谓词
        listOf(count, data).forEach { sql ->
            assertTrue(sql.contains("sum(authz_api_usage.use_count)"), "使用总量聚合缺失: $sql")
            assertTrue(sql.contains("count(distinct authz_api_usage.membership_id)"), "成员聚合缺失: $sql")
            assertTrue(sql.contains("max(authz_api_usage.last_used_at)"), "最近使用聚合缺失: $sql")
            assertTrue(sql.contains("authz_api_usage.tenant_id = ?"), "usage 子查询缺租户谓词: $sql")
            assertTrue(sql.contains("group by authz_api_usage.method, authz_api_usage.path"), "usage 聚合缺分组: $sql")
            assertTrue(sql.contains("authz_role_permissions.tenant_id = ?"), "role 子查询缺租户谓词: $sql")
            assertTrue(sql.contains("authz_roles.status = ?"), "role 计数未排除停用角色: $sql")
            // join 键 = S4 绑定口径（method+path 精确等值；角色计数按 permission_id）
            assertTrue(
                sql.contains("agg_method = authz_permissions.method") && sql.contains("agg_path = authz_permissions.path"),
                "使用聚合 join 键错误: $sql",
            )
            assertTrue(sql.contains("agg_permission_id = authz_permissions.id"), "角色计数 join 键错误: $sql")
            // 外层：租户绑定行（path 非空 = 仅绑定权限）
            assertTrue(sql.contains("authz_permissions.tenant_id = ?"), "外层缺租户谓词: $sql")
            assertTrue(sql.contains("authz_permissions.path is not null"), "未限定绑定行: $sql")
        }

        // 数据查询：僵尸优先排序（last_used_at 升序 + id 稳定兜底）
        assertTrue(data.contains("order by"), "缺排序: $data")
        assertTrue(data.contains("last_used_at asc"), "缺最近使用排序: $data")
        assertTrue(data.contains("authz_permissions.id asc"), "缺 id 稳定排序: $data")
        assertTrue(data.contains("limit") && data.contains("offset"), "缺分页子句: $data")
    }

    @Test
    fun `status filters are pushed down to sql`() {
        val provider = CapturingProvider()
        val repo = newRepo(provider)

        repo.pagePermissionUsageAnalysis(7L, since, PermissionUsageStatusEnum.NEVER_USED, 1L, 20L)
        repo.pagePermissionUsageAnalysis(7L, since, PermissionUsageStatusEnum.DORMANT, 1L, 20L)
        repo.pagePermissionUsageAnalysis(7L, since, PermissionUsageStatusEnum.ACTIVE, 1L, 20L)

        val never = provider.sqls[1]
        val dormant = provider.sqls[3]
        val active = provider.sqls[5]

        assertTrue(never.contains("total_use_count is null"), "NEVER_USED 应筛无使用行: $never")
        assertTrue(dormant.contains("last_used_at < ?"), "DORMANT 应筛窗口外: $dormant")
        assertTrue(active.contains("last_used_at >= ?"), "ACTIVE 应筛窗口内: $active")
    }

    @Test
    fun `unattributed endpoints counts distinct pairs without binding`() {
        val provider = CapturingProvider()
        val repo = newRepo(provider)

        repo.countUnattributedEndpoints(7L)

        assertEquals(1, provider.sqls.size)
        val sql = provider.sqls[0]
        assertTrue(sql.contains("select distinct"), "应按 method+path 去重: $sql")
        assertTrue(sql.contains("not exists"), "应排除已绑定组合: $sql")
        assertTrue(
            sql.contains("authz_permissions.method = authz_api_usage.method") &&
                sql.contains("authz_permissions.path = authz_api_usage.path"),
            "绑定匹配应为 method+path 相关子查询: $sql",
        )
        assertTrue(sql.contains("authz_api_usage.tenant_id = ?"), "缺租户谓词: $sql")
        assertTrue(sql.contains("authz_permissions.tenant_id = ?"), "绑定侧缺租户谓词: $sql")
    }
}
