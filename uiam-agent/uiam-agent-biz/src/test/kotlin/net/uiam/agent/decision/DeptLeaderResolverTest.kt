package net.uiam.agent.decision

import org.jooq.DSLContext
import org.jooq.SQLDialect
import org.jooq.impl.DSL
import org.jooq.tools.jdbc.MockConnection
import org.jooq.tools.jdbc.MockDataProvider
import org.jooq.tools.jdbc.MockExecuteContext
import org.jooq.tools.jdbc.MockResult
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import net.uiam.core.context.RequestContext
import net.uiam.db.tables.OrgMembershipRelations
import net.uiam.db.tables.OrgOrganizations

/**
 * [DeptLeaderResolver] 单测（legacy ERP sidecar bridge Task 9）。
 *
 * jOOQ [MockDataProvider] 内存驱动（与 authn 模块 AppTemplateRepositoryTest 同谱系）：
 * 零外部依赖、无 Docker，验证真实渲染 SQL 的形状（is_primary 优先、租户谓词、
 * 便携写法）与 org 树行走语义（自任领导上溯、环终止、深度帽）。
 *
 * DB coverage gap: 不打活库，MySQL/PG 仅做渲染 SQL 断言，方言特有语义未验证。
 */
class DeptLeaderResolverTest {

    /** 记录执行过的 SQL 并按表回放罐头行。 */
    private class Provider : MockDataProvider {
        val sqls = mutableListOf<String>()

        /** org_membership_relations 查询回放的 org_id（null = 成员无组织关系）。 */
        var relationOrgId: Long? = null

        /** org_organizations 查询回放：orgId -> (parentId, leaderId)。缺 id = 组织不存在。 */
        val orgsById = mutableMapOf<Long, Pair<Long?, Long?>>()

        override fun execute(ctx: MockExecuteContext): Array<MockResult> {
            val sql = ctx.sql().lowercase().replace("`", "").replace("\"", "")
            sqls.add(sql)
            val dsl = DSL.using(SQLDialect.MYSQL)
            return if (sql.contains("org_membership_relations")) {
                val rel = OrgMembershipRelations.ORG_MEMBERSHIP_RELATIONS
                val result = dsl.newResult(rel.ORG_ID)
                relationOrgId?.let { orgId ->
                    val rec = dsl.newRecord(rel.ORG_ID)
                    rec.set(rel.ORG_ID, orgId)
                    result.add(rec)
                }
                arrayOf(MockResult(result.size, result))
            } else {
                val org = OrgOrganizations.ORG_ORGANIZATIONS
                val result = dsl.newResult(org.PARENT_ID, org.LEADER_ID)
                val boundOrgId = ctx.bindings()?.firstOrNull() as? Number
                boundOrgId?.toLong()?.let { id ->
                    orgsById[id]?.let { (parent, leader) ->
                        val rec = dsl.newRecord(org.PARENT_ID, org.LEADER_ID)
                        rec.set(org.PARENT_ID, parent)
                        rec.set(org.LEADER_ID, leader)
                        result.add(rec)
                    }
                }
                arrayOf(MockResult(result.size, result))
            }
        }
    }

    @BeforeEach
    fun cleanContext() {
        RequestContext.clear()
    }

    private fun newResolver(provider: Provider, dialect: SQLDialect = SQLDialect.MYSQL): DeptLeaderResolver =
        DeptLeaderResolver(DSL.using(MockConnection(provider), dialect))

    @Test
    fun `leader of the primary org is returned`() {
        val provider = Provider()
        provider.relationOrgId = 11L
        provider.orgsById[11L] = Pair(null, 777L)
        val resolver = newResolver(provider)

        assertEquals(777L, resolver.resolve(tenantId = 1L, membershipId = 42L))

        val relSql = provider.sqls[0]
        assertTrue(relSql.contains("org_membership_relations"), "应查成员组织关系表: $relSql")
        assertTrue(relSql.contains("tenant_id = ?"), "应带显式租户谓词: $relSql")
        assertTrue(relSql.contains("membership_id = ?"), "应按成员过滤: $relSql")
        assertTrue(relSql.contains("is_primary desc") && relSql.contains("id asc"), "主组织优先（多主取最小 id，无主回退最小 id）: $relSql")
        assertTrue(relSql.contains("limit ?"), "应取单行: $relSql")
        val orgSql = provider.sqls[1]
        assertTrue(orgSql.contains("org_organizations"), "应查组织表: $orgSql")
        assertTrue(orgSql.contains("leader_id") && orgSql.contains("parent_id"), "应读负责人与父组织: $orgSql")
        assertTrue(orgSql.contains("deleted_at is null"), "应排除软删组织: $orgSql")
    }

    @Test
    fun `sql rendering is portable across mysql and postgres`() {
        val mysqlProvider = Provider()
        mysqlProvider.relationOrgId = 11L
        mysqlProvider.orgsById[11L] = Pair(null, 777L)
        assertEquals(777L, newResolver(mysqlProvider, SQLDialect.MYSQL).resolve(1L, 42L))

        val pgProvider = Provider()
        pgProvider.relationOrgId = 11L
        pgProvider.orgsById[11L] = Pair(null, 777L)
        assertEquals(777L, newResolver(pgProvider, SQLDialect.POSTGRES).resolve(1L, 42L))

        listOf(mysqlProvider.sqls, pgProvider.sqls).forEach { sqls ->
            sqls.forEach { sql ->
                assertTrue(sql.contains("tenant_id = ?"), "双方言都必须带租户谓词: $sql")
            }
        }
    }

    @Test
    fun `leader equal to the member escalates to the parent org`() {
        val provider = Provider()
        provider.relationOrgId = 11L
        provider.orgsById[11L] = Pair(5L, 42L)   // 本组织负责人就是成员本人 → 上溯
        provider.orgsById[5L] = Pair(null, 999L)
        val resolver = newResolver(provider)

        assertEquals(999L, resolver.resolve(tenantId = 1L, membershipId = 42L))
        assertEquals(2, provider.sqls.size - 1, "应恰好走访两级组织")
    }

    @Test
    fun `cycle in the org tree terminates and returns null`() {
        val provider = Provider()
        provider.relationOrgId = 11L
        provider.orgsById[11L] = Pair(12L, null)
        provider.orgsById[12L] = Pair(11L, null)  // 组织树成环
        val resolver = newResolver(provider)

        assertNull(resolver.resolve(tenantId = 1L, membershipId = 42L))
        val orgVisits = provider.sqls.size - 1
        assertTrue(orgVisits <= 32, "visited 集合应终止环走访，实际走访 $orgVisits 次")
    }

    @Test
    fun `member without org relation returns null`() {
        val provider = Provider()
        provider.relationOrgId = null
        val resolver = newResolver(provider)

        assertNull(resolver.resolve(tenantId = 1L, membershipId = 42L))
        assertEquals(1, provider.sqls.size, "无组织关系时不应再查组织表")
    }

    @Test
    fun `self led root org without parent returns null`() {
        val provider = Provider()
        provider.relationOrgId = 11L
        provider.orgsById[11L] = Pair(null, 42L)  // 根组织负责人 = 成员本人，无上级
        val resolver = newResolver(provider)

        assertNull(resolver.resolve(tenantId = 1L, membershipId = 42L))
    }

    @Test
    fun `missing org row terminates with null`() {
        val provider = Provider()
        provider.relationOrgId = 11L
        provider.orgsById[11L] = Pair(5L, 42L)  // 上溯指向的组织不存在
        val resolver = newResolver(provider)

        assertNull(resolver.resolve(tenantId = 1L, membershipId = 42L))
    }
}
