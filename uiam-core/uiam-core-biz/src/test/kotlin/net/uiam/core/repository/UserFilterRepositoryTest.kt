package net.uiam.core.repository

import org.jooq.Record
import org.jooq.impl.DSL
import org.jooq.tools.jdbc.MockConnection
import org.jooq.tools.jdbc.MockDataProvider
import org.jooq.tools.jdbc.MockExecuteContext
import org.jooq.tools.jdbc.MockResult
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import net.uiam.core.domain.entity.UserFilterEntity
import net.uiam.db.tables.IdentityUserFilters
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import java.time.Instant

/**
 * UserFilterRepository unit tests（MockConnection 模式，同 AttributeRepositoryTest）。
 *
 * 驱动真实 jOOQ 渲染路径，重点覆盖 Task 15 隔离契约：
 * owner_user_id 谓词必须出现在 findByUuid / pageByOwner / update / softDelete 全链路
 * （判别力来自绑定值断言，而非 select 列名包含）。
 *
 * **DB coverage gap:** 不在真实 MySQL/PostgreSQL 上执行，方言语义未在此验证。
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
class UserFilterRepositoryTest {

    private val table = IdentityUserFilters.IDENTITY_USER_FILTERS

    private val snowflake = SnowflakeIdGenerator(workerId = 1, epoch = Instant.parse("2026-01-01T00:00:00Z"))

    /**
     * 捕获最后执行的 SQL/绑定并返回罐头结果：
     * SELECT -> 预加载行（默认空）；INSERT/UPDATE -> 1 行受影响。
     */
    private class CapturingProvider(
        val table: org.jooq.Table<*>,
        var updateRows: Int = 1,
    ) : MockDataProvider {
        var lastSql: String? = null
        var lastBinds: List<Any?> = emptyList()
        private var selectRows: List<Record> = emptyList()

        fun loadSelectRows(rows: List<Record>) {
            selectRows = rows
        }

        override fun execute(ctx: MockExecuteContext): Array<MockResult> {
            lastSql = ctx.sql().lowercase().replace("`", "")
            lastBinds = ctx.bindings()?.toList().orEmpty()
            val sqlLower = ctx.sql().trim().lowercase()
            val dsl = DSL.using(org.jooq.SQLDialect.MYSQL)
            return when {
                // pageSelect 内部先执行 fetchCount 的 count 查询：必须返回一条 count 行
                sqlLower.startsWith("select count") -> {
                    val countField = DSL.field("count", Int::class.java)
                    val result = dsl.newResult(countField)
                    val rec = dsl.newRecord(countField)
                    rec.setValue(countField, selectRows.size)
                    result.add(rec)
                    arrayOf(MockResult(1, result))
                }
                sqlLower.startsWith("select") -> {
                    val result = dsl.newResult(*table.fields())
                    selectRows.forEach { result.add(it) }
                    arrayOf(MockResult(selectRows.size, result))
                }
                else -> arrayOf(MockResult(updateRows, null))
            }
        }
    }

    private fun newRepo(provider: CapturingProvider): UserFilterRepository =
        UserFilterRepository(DSL.using(MockConnection(provider), org.jooq.SQLDialect.MYSQL), snowflake)

    // ----------------------------------------------------------------------
    // findByUuid — tenant/space/owner/软删谓词
    // ----------------------------------------------------------------------

    @Test
    fun `findByUuid filters tenant space owner and deleted_at`() {
        val provider = CapturingProvider(table)
        val repo = newRepo(provider)
        RequestContextTestSupport.withTenantSpace(9L, 77L) {
            repo.findByUuid(9L, 77L, 55L, "u-1")
        }
        val sql = provider.lastSql!!
        assertTrue(sql.contains("deleted_at is null"), "expected soft-delete filter; sql=$sql")
        assertTrue(sql.contains("uuid"), "expected uuid filter; sql=$sql")
        // 判别力在绑定值：owner/tenant/space/uuid 都必须是 WHERE 绑定
        val binds = provider.lastBinds
        assertTrue(9L in binds, "expected tenant bind; binds=$binds")
        assertTrue(77L in binds, "expected space bind; binds=$binds")
        assertTrue(55L in binds, "expected owner bind; binds=$binds")
        assertTrue("u-1" in binds, "expected uuid bind; binds=$binds")
    }

    // ----------------------------------------------------------------------
    // pageByOwnerFilter — owner 绑定 + created_at desc 默认序 + RSQL 编译产物 AND
    // ----------------------------------------------------------------------

    @Test
    fun `pageByOwnerFilter binds owner and orders by created_at desc`() {
        val provider = CapturingProvider(table)
        val repo = newRepo(provider)
        RequestContextTestSupport.withTenantSpace(9L, 77L) {
            repo.pageByOwnerFilter(
                9L, 77L, 55L,
                extraCondition = net.uiam.core.search.UserFilterRsqlFilterAdapter.parse("name==*VIP*"),
                orderBy = net.uiam.core.search.UserFilterRsqlFilterAdapter.DEFAULT_SORT,
                pageNum = 1, pageSize = 20
            )
        }
        val sql = provider.lastSql!!
        assertTrue(sql.contains("order by"), "expected ordering; sql=$sql")
        assertTrue(sql.contains("created_at desc"), "expected created_at desc; sql=$sql")
        assertTrue(sql.contains("name"), "expected compiled filter column; sql=$sql")
        val binds = provider.lastBinds
        assertTrue(55L in binds, "expected owner bind; binds=$binds")
        assertTrue(9L in binds, "expected tenant bind; binds=$binds")
        assertTrue(77L in binds, "expected space bind; binds=$binds")
    }

    // ----------------------------------------------------------------------
    // insert — 回填 id/uuid
    // ----------------------------------------------------------------------

    @Test
    fun `insert fills snowflake id and uuid and stores filter_json`() {
        val provider = CapturingProvider(table)
        val repo = newRepo(provider)
        val e = UserFilterEntity(
            tenantId = 9L, spaceId = 77L, ownerUserId = 55L,
            name = "在职成员", filterJson = """{"root":{"logic":"and","conditions":[]}}"""
        )
        val rows = repo.insert(e)
        assertEquals(1, rows)
        assertTrue(e.id != null, "snowflake id must be backfilled")
        assertTrue(!e.uuid.isNullOrBlank(), "uuid must be backfilled")
        val sql = provider.lastSql!!
        assertTrue(sql.startsWith("insert"), "expected INSERT; sql=$sql")
        assertTrue(sql.contains("identity_user_filters"), "wrong table; sql=$sql")
        assertTrue(
            provider.lastBinds.any { it is String && it.contains("\"root\"") },
            "expected filter_json bind; binds=${provider.lastBinds}"
        )
    }

    // ----------------------------------------------------------------------
    // update — owner 谓词守卫
    // ----------------------------------------------------------------------

    @Test
    fun `update guards by id and owner_user_id in WHERE not just SET`() {
        val provider = CapturingProvider(table)
        val repo = newRepo(provider)
        RequestContextTestSupport.withTenantSpace(9L, 77L) {
            repo.update(
                UserFilterEntity(
                    id = 100L, uuid = "u-1", tenantId = 9L, spaceId = 77L, ownerUserId = 55L,
                    name = "改名", filterJson = """{"root":{"logic":"and","conditions":[]}}"""
                )
            )
        }
        val sql = provider.lastSql!!
        assertTrue(sql.startsWith("update"), "expected UPDATE; sql=$sql")
        // set-based update 的 SET 子句本身就含 owner_user_id/tenant_id（行 106-108），
        // 全 SQL contains 无判别力——守卫断言必须落在 WHERE 片段
        val whereFragment = sql.substringAfter("where")
        assertTrue(whereFragment.contains("id ="), "expected id guard in WHERE; sql=$sql")
        assertTrue(whereFragment.contains("owner_user_id"), "expected owner guard in WHERE; sql=$sql")
        assertTrue(whereFragment.contains("tenant_id"), "expected tenant guard in WHERE (andTenantIdIfScoped); sql=$sql")
        val binds = provider.lastBinds
        assertTrue(55L in binds, "expected owner bind; binds=$binds")
        assertTrue(100L in binds, "expected id bind; binds=$binds")
    }

    // ----------------------------------------------------------------------
    // softDelete — 软删形状（UPDATE 而非 DELETE）+ owner 守卫
    // ----------------------------------------------------------------------

    @Test
    fun `softDelete emits guarded UPDATE not DELETE`() {
        val provider = CapturingProvider(table)
        val repo = newRepo(provider)
        RequestContextTestSupport.withTenantSpace(9L, 77L) {
            repo.softDelete(100L, 55L, 55L)
        }
        val sql = provider.lastSql!!
        assertTrue(sql.startsWith("update"), "expected UPDATE; sql=$sql")
        assertTrue(sql.contains("deleted_at"), "must set deleted_at; sql=$sql")
        assertTrue(sql.contains("deleted_by"), "must set deleted_by; sql=$sql")
        // softDelete 的 SET 只写 deleted_at/deleted_by，owner 守卫断言同样收敛到 WHERE 片段防回归
        val whereFragment = sql.substringAfter("where")
        assertTrue(whereFragment.contains("deleted_at is null"), "expected idempotency guard in WHERE; sql=$sql")
        assertTrue(whereFragment.contains("owner_user_id"), "expected owner guard in WHERE; sql=$sql")
        val binds = provider.lastBinds
        assertTrue(55L in binds, "expected owner bind; binds=$binds")
    }
}
