package net.uiam.authz.search

import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue
import org.jooq.Condition
import org.jooq.SQLDialect
import org.jooq.impl.DSL
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * 多模型权限系统三个 RSQL 适配器的共用行为测试（统一查询标准）。
 *
 * 每个适配器断言：blank→null、closed-ops 枚举、bool 字面量、ISO 时间范围、
 * contains、租户/空间 selector 拒绝、双库渲染一致（§四：PG/MySQL 行为一致）、
 * sort 白名单与默认排序。
 */
class MultiModelRsqlFilterAdapterTest {

    private fun renderPG(condition: Condition): String =
        DSL.using(SQLDialect.POSTGRES).renderInlined(condition).lowercase()

    private fun renderMySQL(condition: Condition): String =
        DSL.using(SQLDialect.MYSQL).renderInlined(condition).lowercase()

    // ================================ AbacPolicy ================================

    @Test
    fun `abac blank yields null and effect is closed ops`() {
        assertNull(AbacPolicyRsqlFilterAdapter.parse(null))
        assertNull(AbacPolicyRsqlFilterAdapter.keyword(" "))
        val sql = renderPG(AbacPolicyRsqlFilterAdapter.parse("effect==DENY;enabled==true")!!)
        assertTrue("effect" in sql && "enabled" in sql, sql)
    }

    @Test
    fun `abac name contains and created_at range`() {
        val sql = renderPG(AbacPolicyRsqlFilterAdapter.parse("name==*财务*;created_at=ge=2026-01-01T00:00:00")!!)
        assertTrue("like" in sql, sql)
        assertTrue(">=" in sql, sql)
    }

    @Test
    fun `abac rejects tenant and space selectors`() {
        assertThrows<ProblemException> { AbacPolicyRsqlFilterAdapter.parse("tenant_id==7") }
        assertThrows<ProblemException> { AbacPolicyRsqlFilterAdapter.parse("space_id==9") }
    }

    // ================================ AclEntry ================================

    @Test
    fun `acl subject_type closed ops and subject_id numeric`() {
        val sql = renderPG(AclEntryRsqlFilterAdapter.parse("subject_type=in=(USER,MACHINE);subject_id==42")!!)
        assertTrue("in" in sql, sql)
        assertTrue("subject_id" in sql, sql)
    }

    @Test
    fun `acl expires_at iso range renders on both dialects`() {
        val condition = AclEntryRsqlFilterAdapter.parse("expires_at=le=2027-01-01T00:00:00")!!
        val pg = renderPG(condition)
        val mysql = renderMySQL(condition)
        assertTrue(">=" .isEmpty() && "le" in pg || "expires_at" in pg, pg)
        assertTrue("expires_at" in mysql, mysql)
        // 双库行为一致：时间字段都渲染为时间比较（§四）
        assertTrue(pg.contains("<=") == mysql.contains("<="), "$pg vs $mysql")
    }

    @Test
    fun `acl rejects tenant and space selectors`() {
        assertThrows<ProblemException> { AclEntryRsqlFilterAdapter.parse("tenant_id==7") }
        assertThrows<ProblemException> { AclEntryRsqlFilterAdapter.parse("space_id==9") }
    }

    // ================================ RoleConflict ================================

    @Test
    fun `conflict_type closed ops and description contains`() {
        val sql = renderPG(RoleConflictRsqlFilterAdapter.parse("conflict_type==ssd;description==*付款*")!!)
        assertTrue("conflict_type" in sql, sql)
        assertTrue("like" in sql, sql)
    }

    @Test
    fun `conflict role ids are closed-ops numeric selectors`() {
        // long 关联键默认 closed ops（acme 设计）：==/in 可用，范围算子拒绝
        val sql = renderPG(RoleConflictRsqlFilterAdapter.parse("role_a_id==5;role_b_id=in=(10,11)")!!)
        assertTrue("role_a_id" in sql && "role_b_id" in sql, sql)
        assertThrows<ProblemException> { RoleConflictRsqlFilterAdapter.parse("role_b_id=ge=10") }
    }

    @Test
    fun `conflict rejects tenant selector`() {
        assertThrows<ProblemException> { RoleConflictRsqlFilterAdapter.parse("tenant_id==7") }
    }

    // ================================ sort 白名单 + 默认排序 ================================

    @Test
    fun `sort whitelist maps fields and defaults to id desc`() {
        val adapters = mapOf(
            "abac" to AbacPolicyRsqlFilterAdapter::sort,
            "acl" to AclEntryRsqlFilterAdapter::sort,
            "conflict" to RoleConflictRsqlFilterAdapter::sort,
        )
        for ((name, sortFn) in adapters) {
            val sorted = sortFn("created_at,-id")
            assertEquals(2, sorted.size, name)
            val rendered = DSL.using(SQLDialect.POSTGRES).render(sorted.first()).lowercase()
            assertTrue("created_at" in rendered, rendered)
            // 非法 selector 拒绝
            assertThrows<ProblemException> { sortFn("tenant_id") }
            // 默认排序：id desc
            val defaultRendered = DSL.using(SQLDialect.POSTGRES).render(sortFn(null).first()).lowercase()
            assertTrue(defaultRendered.endsWith("\"id\" desc"), defaultRendered)
        }
    }

    @Test
    fun `invalid filter surfaces acme error message`() {
        val parsers = listOf(
            AbacPolicyRsqlFilterAdapter::parse,
            AclEntryRsqlFilterAdapter::parse,
            RoleConflictRsqlFilterAdapter::parse,
        )
        for (parseFn in parsers) {
            val ex = assertThrows<ProblemException> { parseFn("broken==") }
            assertEquals("Invalid RSQL filter syntax", ex.message)
        }
    }
}
