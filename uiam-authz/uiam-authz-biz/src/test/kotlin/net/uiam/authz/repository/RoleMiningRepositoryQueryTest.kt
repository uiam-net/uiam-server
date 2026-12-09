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
 * 角色挖掘仓储 SQL 形状测试（role-mining S6，jOOQ MockConnection，无活库）。
 *
 * 关键安全/正确性形状：
 * 1. usage_agg 子查询：subject_roles(subject_type=USER, 未删, 租户) × api_usage(租户)
 *    经 subject_id = membership_id 连接，按 (role_id, method, path) 分组；
 * 2. holders_agg 同租户同主体过滤；
 * 3. 主查询：启用角色 + 未删角色权限 + 绑定权限（path 非空）+ 双租户谓词；
 * 4. 状态筛选下推（分页正确性）。
 */
class RoleMiningRepositoryQueryTest {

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
        RoleMiningRepository(DSL.using(MockConnection(provider), SQLDialect.MYSQL))

    private val since = LocalDateTime.of(2026, 9, 1, 0, 0)

    @Test
    fun `matrix joins holder usage aggregates with tenant scoping`() {
        val provider = CapturingProvider()
        val repo = newRepo(provider)

        val page = repo.pagePermissionUsageMatrix(7L, since, null, 1L, 20L)

        assertEquals(0L, page.pagination.total)
        assertEquals(2, provider.sqls.size, "count + data 两句")
        listOf(provider.sqls[0], provider.sqls[1]).forEach { sql ->
            // usage_agg：持有者 × 使用，成员关系经 subject_id = membership_id
            assertTrue(
                sql.contains("authz_api_usage.membership_id = authz_subject_roles.subject_id"),
                "使用应按持有关系连接: $sql",
            )
            assertTrue(
                sql.contains("authz_subject_roles.subject_type = ?"),
                "主体类型应限定 USER: $sql",
            )
            assertTrue(
                sql.contains("authz_subject_roles.tenant_id = ?") && sql.contains("authz_api_usage.tenant_id = ?"),
                "子查询双租户谓词缺失: $sql",
            )
            assertTrue(
                sql.contains("group by authz_subject_roles.role_id, authz_api_usage.method, authz_api_usage.path"),
                "使用聚合应按 (role, method, path) 分组: $sql",
            )
            assertTrue(sql.contains("count(distinct authz_api_usage.membership_id)"), "成员去重聚合缺失: $sql")
            assertTrue(sql.contains("max(authz_api_usage.last_used_at)"), "最近使用聚合缺失: $sql")
            // holders_agg
            assertTrue(sql.contains("group by authz_subject_roles.role_id"), "持有者聚合缺失: $sql")
            assertTrue(sql.contains("authz_subject_roles.deleted_at is null"), "持有者聚合未排除软删: $sql")
            // 主查询
            assertTrue(
                sql.contains("authz_roles.tenant_id = ?") && sql.contains("authz_roles.status = ?"),
                "角色租户/启用过滤缺失: $sql",
            )
            assertTrue(
                sql.contains("authz_role_permissions.tenant_id = ?") && sql.contains("authz_role_permissions.deleted_at is null"),
                "角色权限过滤缺失: $sql",
            )
            assertTrue(sql.contains("authz_permissions.path is not null"), "未限定绑定权限行: $sql")
            assertTrue(
                sql.contains("agg_method = authz_permissions.method") && sql.contains("agg_path = authz_permissions.path"),
                "使用聚合 join 键错误: $sql",
            )
            assertTrue(sql.contains("agg_role_id = authz_roles.id"), "聚合 join 角色键错误: $sql")
        }
    }

    @Test
    fun `status filters are pushed down to sql`() {
        val provider = CapturingProvider()
        val repo = newRepo(provider)

        repo.pagePermissionUsageMatrix(7L, since, PermissionUsageStatusEnum.NEVER_USED, 1L, 20L)
        repo.pagePermissionUsageMatrix(7L, since, PermissionUsageStatusEnum.DORMANT, 1L, 20L)
        repo.pagePermissionUsageMatrix(7L, since, PermissionUsageStatusEnum.ACTIVE, 1L, 20L)

        assertTrue(provider.sqls[1].contains("total_use_count is null"), "NEVER_USED 应筛无使用行")
        assertTrue(provider.sqls[3].contains("last_used_at < ?"), "DORMANT 应筛窗口外")
        assertTrue(provider.sqls[5].contains("last_used_at >= ?"), "ACTIVE 应筛窗口内")
    }

    @Test
    fun `list variant emits single data query`() {
        val provider = CapturingProvider()
        val repo = newRepo(provider)

        repo.listPermissionUsageMatrix(7L, since)

        assertEquals(1, provider.sqls.size, "全量矩阵只发数据查询")
        assertTrue(provider.sqls[0].contains("order by"), "应带稳定排序")
        assertTrue(provider.sqls[0].contains("authz_roles.code asc"), "角色分组排序缺失")
    }
}
