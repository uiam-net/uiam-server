package net.uiam.core.repository

import org.jooq.DSLContext
import org.jooq.SQLDialect
import org.jooq.impl.DSL
import org.jooq.tools.jdbc.MockConnection
import org.jooq.tools.jdbc.MockDataProvider
import org.jooq.tools.jdbc.MockExecuteContext
import org.jooq.tools.jdbc.MockResult
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import net.uiam.core.context.RequestContext
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import net.uiam.db.tables.IdentityMemberships

/**
 * 成员关键词反查（identity-nl-query P17）的 SQL 形状测试。
 *
 * 测试基建与 RoleRepositoryBindingScopeTest 相同：jOOQ MockDataProvider 驱动真实
 * DSLContext，断言渲染 SQL 形状（无活库依赖）。关键安全形状：
 * 1. EXISTS 子查询内 subject_type=USER + subject_roles 租户谓词必须同时出现；
 * 2. code/name 的 OR 必须带括号——若括号丢失，name 分支会逃出
 *    subject/tenant 约束（跨租户隔离回归）；
 * 3. 角色/权限侧 status=1 + 未软删。
 */
class MembershipRepositoryKeywordQueryTest {

    private val crypto = net.uiam.core.crypto.TestUiamCryptoKeys.service()

    private val table = IdentityMemberships.IDENTITY_MEMBERSHIPS

    private class CapturingProvider(
        private val table: IdentityMemberships
    ) : MockDataProvider {
        var lastSql: String? = null
        var lastBinds: List<Any?> = emptyList()

        override fun execute(ctx: MockExecuteContext): Array<MockResult> {
            val sql = ctx.sql().lowercase().replace("`", "")
            lastSql = sql
            lastBinds = ctx.bindings()?.toList().orEmpty()
            // pageSelect 先发 count 查询再发数据查询，分别返回对应形状
            if (sql.contains("count(")) {
                val dsl = DSL.using(SQLDialect.MYSQL)
                val countField = DSL.field("count", Int::class.java)
                val countResult = dsl.newResult(countField)
                val record = dsl.newRecord(countField)
                record.values(0)
                countResult.add(record)
                return arrayOf(MockResult(1, countResult))
            }
            val result = DSL.using(SQLDialect.MYSQL).newResult(*table.fields())
            return arrayOf(MockResult(0, result))
        }
    }

    @AfterEach
    fun tearDown() = RequestContext.clear()

    private fun newRepo(provider: CapturingProvider): MembershipRepository {
        val dsl: DSLContext = DSL.using(MockConnection(provider), SQLDialect.MYSQL)
        return MembershipRepository(dsl, mock(SnowflakeIdGenerator::class.java), crypto)
    }

    @Test
    fun `role keyword query joins roles inside exists with tenant and subject constraints`() {
        val provider = CapturingProvider(table)
        val repo = newRepo(provider)
        RequestContext.setTenantId(10L)

        repo.pageMembershipsByRoleKeywordFilter(
            roleKeyword = "财务",
            extraCondition = null,
            orderBy = MembershipRepository.DEFAULT_SORT,
            pageNum = 1,
            pageSize = 50
        )

        val sql = provider.lastSql.orEmpty()
        assertTrue(sql.contains("exists"))
        assertTrue(sql.contains("join authz_roles"))
        assertTrue(sql.contains("subject_type"))
        assertTrue(sql.contains("subject_id"))
        assertTrue(sql.contains("tenant_id"))
        assertTrue(sql.contains("deleted_at is null"))
        assertTrue(sql.contains("status"))
        // OR 括号形状：code 与 name 匹配必须括成单条件，防止 name 分支逃出租户/subject 约束
        assertTrue(
            sql.contains("(lower(authz_roles.code) like ? or lower(authz_roles.name) like ?)"),
            "OR 必须括号化，实际 SQL: $sql"
        )
        assertTrue(
            provider.lastBinds.contains("%财务%"),
            "绑定参数应含通配符包裹的关键词，实际 binds: ${provider.lastBinds}"
        )
    }

    @Test
    fun `permission keyword query chains role permissions and permissions inside exists`() {
        val provider = CapturingProvider(table)
        val repo = newRepo(provider)
        RequestContext.setTenantId(10L)

        repo.pageMembershipsByPermissionKeywordFilter(
            permissionKeyword = "导出",
            extraCondition = null,
            orderBy = MembershipRepository.DEFAULT_SORT,
            pageNum = 1,
            pageSize = 50
        )

        val sql = provider.lastSql.orEmpty()
        assertTrue(sql.contains("exists"))
        assertTrue(sql.contains("join authz_role_permissions"))
        assertTrue(sql.contains("join authz_permissions"))
        assertTrue(sql.contains("subject_type"))
        assertTrue(sql.contains("tenant_id"))
        assertTrue(
            sql.contains("(lower(authz_permissions.code) like ? or lower(authz_permissions.name) like ?)"),
            "OR 必须括号化，实际 SQL: $sql"
        )
        // role_permissions 自身未软删
        assertTrue(sql.contains("deleted_at is null"))
        assertFalse(sql.contains("on duplicate"), "查询语句不得含写入子句")
    }

    @Test
    fun `queries skip tenant predicate when context absent and visitor listener is last line of defense`() {
        val provider = CapturingProvider(table)
        val repo = newRepo(provider)
        RequestContext.clear()

        repo.pageMembershipsByRoleKeywordFilter("财务", null, MembershipRepository.DEFAULT_SORT, 1, 50)

        val sql = provider.lastSql.orEmpty()
        assertTrue(sql.contains("exists"))
        // andTenantIdIfScoped 的既定语义：无上下文不追加（DETECT 模式由 VisitListener 兜底）
        assertFalse(sql.contains("tenant_id = ?"), "无租户上下文时不应渲染租户谓词，实际 SQL: $sql")
    }
}
