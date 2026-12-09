package net.uiam.authz.repository

import org.jooq.DSLContext
import org.jooq.SQLDialect
import org.jooq.impl.DSL
import org.jooq.tools.jdbc.MockConnection
import org.jooq.tools.jdbc.MockDataProvider
import org.jooq.tools.jdbc.MockExecuteContext
import org.jooq.tools.jdbc.MockResult
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import net.uiam.db.tables.AuthzPermissions

/**
 * 权限描述 AI 目标集查询的 SQL 形状测试。
 *
 * 测试基建与 RoleRepositoryBindingScopeTest 相同：jOOQ MockDataProvider 驱动真实
 * DSLContext，断言渲染 SQL 形状（无活库依赖）。关键安全形状：tenant + space +
 * 非系统预置（is_system）+ 描述为空基线必须同时出现——AI 只能看/改本空间自建权限。
 */
class PermissionMissingDescriptionQueryTest {

    private val table = AuthzPermissions.AUTHZ_PERMISSIONS

    private class CapturingProvider(
        private val table: AuthzPermissions
    ) : MockDataProvider {
        var lastSql: String? = null

        override fun execute(ctx: MockExecuteContext): Array<MockResult> {
            lastSql = ctx.sql().lowercase().replace("`", "")
            val result = DSL.using(SQLDialect.MYSQL).newResult(*table.fields())
            return arrayOf(MockResult(0, result))
        }
    }

    @Test
    fun `findMissingDescriptions should enforce tenant space non-system and empty description`() {
        val provider = CapturingProvider(table)
        val dsl: DSLContext = DSL.using(MockConnection(provider), SQLDialect.MYSQL)
        val repo = PermissionRepository(dsl)

        repo.findMissingDescriptions(tenantId = 42L, spaceId = 7L, type = null, limit = 50)

        val sql = provider.lastSql.orEmpty()
        assertTrue(sql.contains("tenant_id"))
        assertTrue(sql.contains("space_id"))
        assertTrue(sql.contains("is_system"))
        assertTrue(sql.contains("description is null"))
        assertTrue(sql.contains("deleted_at is null"))
        assertTrue(sql.contains("limit"))
    }

    @Test
    fun `findMissingDescriptions should apply optional type filter`() {
        val provider = CapturingProvider(table)
        val dsl: DSLContext = DSL.using(MockConnection(provider), SQLDialect.MYSQL)
        val repo = PermissionRepository(dsl)

        repo.findMissingDescriptions(tenantId = 42L, spaceId = 7L, type = "api", limit = 50)

        val sql = provider.lastSql.orEmpty()
        assertTrue(sql.contains("type"))
    }
}
