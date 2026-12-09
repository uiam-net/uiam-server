package net.uiam.core.repository

import org.jooq.impl.DSL
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.DisplayName
import org.junit.jupiter.api.Nested
import org.junit.jupiter.api.Test
import net.uiam.core.context.RequestContext
import net.uiam.db.tables.IdentityMemberships
import net.uiam.db.tables.TenantTenants
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * [TenantScopedQueries] 扩展函数测试（P0 方案 S3）。
 *
 * 验证助手生成正确的 jOOQ Condition——这是"修复调用点"的机械工具，
 * 必须保证：(a) 对租户表追加 tenant 谓词；(b) 对全局表不追加；(c) 与
 * TenantScopeVisitListener 的 AST 识别兼容。
 *
 * @author UIAM Team
 */
@DisplayName("TenantScopedQueries 助手")
class TenantScopedQueriesTest {

    @AfterEach
    fun cleanup() {
        RequestContext.clear()
    }

@Nested
@DisplayName("andTenantIdIfScoped")
inner class AndTenantIdIfScoped {

    @Test
    fun `租户表 + 有 tenant 上下文 - 追加 tenant 谓词`() {
        RequestContext.setTenant(100L, "acme")
        val t = IdentityMemberships.IDENTITY_MEMBERSHIPS
        val base = t.ID.eq(5L)

        val result = base.andTenantIdIfScoped(t)
        val sql = DSL.using(org.jooq.SQLDialect.MYSQL).render(result)

        // SQL 应同时包含 id 和 tenant_id 谓词（jOOQ 用 backtick 引号 + bind 占位）
        assertTrue("ID" in sql, "应保留原 id 谓词: $sql")
        assertTrue("TENANT_ID" in sql, "应追加 tenant_id 谓词: $sql")
    }

    @Test
    fun `全局表 - 不追加 tenant 谓词`() {
        RequestContext.setTenant(100L, "acme")
        val t = TenantTenants.TENANT_TENANTS
        val base = t.CODE.eq("acme")

        val result = base.andTenantIdIfScoped(t)
        val sql = DSL.using(org.jooq.SQLDialect.MYSQL).render(result)

        // tenant_tenants 没有 tenant_id 列，条件不变
        assertTrue("CODE" in sql, "应保留原谓词: $sql")
        assertTrue("TENANT_ID" !in sql, "不应追加 tenant_id 谓词: $sql")
    }

    @Test
    fun `无 RequestContext 时 - 不追加 tenant 谓词（bootstrap 豁免）`() {
        RequestContext.clear()
        val t = IdentityMemberships.IDENTITY_MEMBERSHIPS
        val base = t.ID.eq(5L)

        val result = base.andTenantIdIfScoped(t)
        val sql = DSL.using(org.jooq.SQLDialect.MYSQL).render(result)

        // 无 tenant 上下文，不加谓词（VisitListener 兜底）
        assertTrue("ID" in sql, "应保留原谓词: $sql")
        assertTrue("TENANT_ID" !in sql, "无上下文不应追加: $sql")
    }
}

@Nested
@DisplayName("andSpaceIdIfScoped")
inner class AndSpaceIdIfScoped {

    @Test
    fun `双维度表 + 有 space 上下文 - 追加 space 谓词`() {
        RequestContext.setTenant(100L, "acme")
        RequestContext.setSpaceId(7L)
        val t = IdentityMemberships.IDENTITY_MEMBERSHIPS
        val base = t.ID.eq(5L)

        val result = base.andSpaceIdIfScoped(t)
        val sql = DSL.using(org.jooq.SQLDialect.MYSQL).render(result)

        assertTrue("SPACE_ID" in sql, "应追加 space_id 谓词: $sql")
    }

    @Test
    fun `无 space 上下文 - 不追加 space 谓词`() {
        RequestContext.setTenant(100L, "acme")
        // 不设 spaceId
        val t = IdentityMemberships.IDENTITY_MEMBERSHIPS
        val base = t.ID.eq(5L)

        val result = base.andSpaceIdIfScoped(t)
        val sql = DSL.using(org.jooq.SQLDialect.MYSQL).render(result)

        assertTrue("SPACE_ID" !in sql, "无 space 不应追加: $sql")
    }
}

@Nested
@DisplayName("andTenantScoped（组合）")
inner class AndTenantScopedCombo {

    @Test
    fun `同时追加 tenant 和 space 谓词`() {
        RequestContext.setTenant(100L, "acme")
        RequestContext.setSpaceId(7L)
        val t = IdentityMemberships.IDENTITY_MEMBERSHIPS
        val base = t.ID.eq(5L)

        val result = base.andTenantScoped(t)
        val sql = DSL.using(org.jooq.SQLDialect.MYSQL).render(result)

        assertTrue("TENANT_ID" in sql, "应含 tenant 谓词: $sql")
        assertTrue("SPACE_ID" in sql, "应含 space 谓词: $sql")
    }
}

@Nested
@DisplayName("便捷构造器")
inner class Builders {

    @Test
    fun `tenantScopedById - 等价于 id 谓词 + tenant 谓词`() {
        RequestContext.setTenant(100L, "acme")
        val t = IdentityMemberships.IDENTITY_MEMBERSHIPS

        val result = tenantScopedById(t, t.ID, 5L)
        val sql = DSL.using(org.jooq.SQLDialect.MYSQL).render(result)

        assertTrue("ID" in sql, "应含 id 谓词: $sql")
        assertTrue("TENANT_ID" in sql, "应含 tenant 谓词: $sql")
    }

    @Test
    fun `tenantScopedByIds - IN 谓词 + tenant 谓词`() {
        RequestContext.setTenant(100L, "acme")
        val t = IdentityMemberships.IDENTITY_MEMBERSHIPS

        val result = tenantScopedByIds(t, t.ID, listOf(1L, 2L, 3L))
        val sql = DSL.using(org.jooq.SQLDialect.MYSQL).render(result)

        assertTrue("ID" in sql && "in" in sql.lowercase(), "应含 IN 谓词: $sql")
        assertTrue("TENANT_ID" in sql, "应含 tenant 谓词: $sql")
    }
}
}
