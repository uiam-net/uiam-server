package net.uiam.authz.repository

import org.jooq.SQLDialect
import org.jooq.impl.DSL
import org.jooq.tools.jdbc.MockConnection
import org.jooq.tools.jdbc.MockDataProvider
import org.jooq.tools.jdbc.MockExecuteContext
import org.jooq.tools.jdbc.MockResult
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import net.uiam.core.context.RequestContext

/**
 * RolePermissionRepository 挂链清理 / 存活挂链计数的 SQL 形状测试（MockDataProvider 驱动真实 DSLContext，无活库依赖）。
 *
 * 背景：权限删除是终态（无恢复路径）。deleteByPermissionId 用于删除权限时级联清链；
 * countLiveByRoleId 用于角色 Resp 的 permissionCount——存量死链不计入角色可见权限数。
 * 两者都必须走 portable jOOQ（MySQL / PostgreSQL 双兼容），断言渲染 SQL 形状。
 */
class RolePermissionRepositoryQueryTest {

    private class CapturingProvider : MockDataProvider {
        val sqls = mutableListOf<String>()

        override fun execute(ctx: MockExecuteContext): Array<MockResult> {
            val sql = ctx.sql().lowercase().replace("`", "")
            sqls.add(sql)
            val dsl = DSL.using(SQLDialect.MYSQL)
            // fetchCount 需要一行计数值（否则 NPE，见 RoleConflictRepositoryQueryTest 同款处理）
            if (sql.startsWith("select count(")) {
                val countField = DSL.field("count", Long::class.java)
                val record = dsl.newRecord(countField)
                record.set(countField, 0L)
                val result = dsl.newResult(countField)
                result.add(record)
                return arrayOf(MockResult(1, result))
            }
            return arrayOf(MockResult(0, dsl.newResult()))
        }
    }

    @Test
    fun `deleteByPermissionId removes links scoped to current tenant`() {
        val provider = CapturingProvider()
        val repo = RolePermissionRepository(DSL.using(MockConnection(provider), SQLDialect.MYSQL))
        RequestContext.setTenantId(10L)

        repo.deleteByPermissionId(42L)

        RequestContext.clear()
        val sql = provider.sqls.single()
        assertTrue(sql.startsWith("delete from authz_role_permissions"), "应为挂链 DELETE: $sql")
        assertTrue(sql.contains("permission_id = ?"), "应按权限ID过滤: $sql")
        assertTrue(sql.contains("tenant_id = ?"), "应带租户作用域过滤: $sql")
    }

    @Test
    fun `deleteByPermissionId without tenant context keeps permission filter only`() {
        val provider = CapturingProvider()
        val repo = RolePermissionRepository(DSL.using(MockConnection(provider), SQLDialect.MYSQL))

        repo.deleteByPermissionId(42L)

        val sql = provider.sqls.single()
        assertTrue(sql.startsWith("delete from authz_role_permissions"), "应为挂链 DELETE: $sql")
        assertTrue(sql.contains("permission_id = ?"), "应按权限ID过滤: $sql")
        assertTrue(!sql.contains("tenant_id = ?"), "无租户上下文不应追加租户谓词: $sql")
    }

    @Test
    fun `countLiveByRoleId joins permissions and filters soft-deleted rows`() {
        val provider = CapturingProvider()
        val repo = RolePermissionRepository(DSL.using(MockConnection(provider), SQLDialect.MYSQL))
        RequestContext.setTenantId(10L)

        repo.countLiveByRoleId(9L)

        RequestContext.clear()
        val sql = provider.sqls.single()
        assertTrue(sql.startsWith("select count("), "应为计数查询: $sql")
        assertTrue(sql.contains("join authz_permissions"), "应关联权限表: $sql")
        assertTrue(sql.contains("deleted_at is null"), "应过滤已软删权限（存量死链不计入 permissionCount）: $sql")
        assertTrue(sql.contains("role_id = ?"), "应按角色ID过滤: $sql")
    }
}
