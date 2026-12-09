package net.uiam.authz.repository

import org.jooq.DSLContext
import org.jooq.impl.DSL
import org.jooq.tools.jdbc.MockConnection
import org.jooq.tools.jdbc.MockDataProvider
import org.jooq.tools.jdbc.MockExecuteContext
import org.jooq.tools.jdbc.MockResult
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import net.uiam.core.context.RequestContext
import net.uiam.db.tables.AuthzRoles

/**
 * RoleRepository 分配路径作用域测试（ findByIdForBinding）。
 *
 * 背景（运行时锚定 2026-09-08 发现）：assignToUser/assignToMachine 绑定 tenant_id=0
 * 内置角色（如 tenant_provisioner）时，带租户上下文的 getById 走 andTenantIdIfScoped
 * 严格作用域 → 内置角色行不可见 → 404。修复为分配路径走 findByIdForBinding：
 * `tenant_id = 0 OR tenant_id = current`，与角色加载侧（subject_roles 引用全局内置角色）语义对齐。
 *
 * 测试基建与 AppAccessPolicyRepositoryTest 相同：jOOQ MockDataProvider 驱动真实 DSLContext，
 * 断言渲染 SQL 形状（无活库依赖）。
 */
class RoleRepositoryBindingScopeTest {

    private val table = AuthzRoles.AUTHZ_ROLES

    private class CapturingProvider(
        private val table: AuthzRoles
    ) : MockDataProvider {
        var lastSql: String? = null
        var lastBinds: List<Any?> = emptyList()

        override fun execute(ctx: MockExecuteContext): Array<MockResult> {
            lastSql = ctx.sql().lowercase().replace("`", "")
            lastBinds = ctx.bindings()?.toList().orEmpty()
            // SELECT 返回带表字段的空 Result（null result 会触发 jOOQ mock 造行导致映射失败）
            val result = DSL.using(org.jooq.SQLDialect.MYSQL).newResult(*table.fields())
            return arrayOf(MockResult(0, result))
        }
    }

    @AfterEach
    fun tearDown() = RequestContext.clear()

    private fun newRepo(provider: CapturingProvider): RoleRepository {
        val dsl: DSLContext = DSL.using(MockConnection(provider), org.jooq.SQLDialect.MYSQL)
        return RoleRepository(dsl)
    }

    @Test
    fun `findByIdForBinding under tenant context admits builtin global roles`() {
        val provider = CapturingProvider(table)
        val repo = newRepo(provider)
        RequestContext.setTenantId(10L)

        repo.findByIdForBinding(400001L)

        val where = whereOf(provider)
        assertTrue(where.contains("deleted_at is null"), "应带软删过滤: $where")
        assertTrue(where.contains("or"), "应含 OR 分支: $where")
        val longs = provider.lastBinds.filterIsInstance<Long>()
        assertTrue(longs.contains(0L) && longs.contains(10L), "应同时放行内置(0)与当前租户(10): binds=${provider.lastBinds}")
    }

    @Test
    fun `findByIdForBinding without tenant context falls back to scoped findById`() {
        val provider = CapturingProvider(table)
        val repo = newRepo(provider)

        repo.findByIdForBinding(400001L)

        val where = whereOf(provider)
        assertFalse(where.contains("tenant_id"), "无上下文应与既有 findById 行为一致（不加租户谓词）: $where")
    }

    @Test
    fun `findById remains strictly scoped under tenant context`() {
        val provider = CapturingProvider(table)
        val repo = newRepo(provider)
        RequestContext.setTenantId(10L)

        repo.findById(400001L)

        val where = whereOf(provider)
        assertTrue(where.contains("tenant_id"), "CRUD 路径保持严格作用域: $where")
        val longs = provider.lastBinds.filterIsInstance<Long>()
        assertFalse(longs.contains(0L), "CRUD 路径不得放行内置全局行: binds=${provider.lastBinds}")
    }

    private fun whereOf(provider: CapturingProvider): String =
        provider.lastSql?.substringAfter(" where ", " ") ?: error("no SQL executed")
}
