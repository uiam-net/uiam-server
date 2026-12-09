package net.uiam.audit.service.impl

import org.jooq.DSLContext
import org.jooq.SQLDialect
import org.jooq.impl.DSL
import org.jooq.tools.jdbc.MockConnection
import org.jooq.tools.jdbc.MockDataProvider
import org.jooq.tools.jdbc.MockExecuteContext
import org.jooq.tools.jdbc.MockResult
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import net.uiam.audit.service.AuditIdentifierResolver
import net.uiam.audit.service.AuditSubjectResolver
import net.uiam.db.tables.SysLogs
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator

/**
 * 最后成功登录聚合查询（identity-nl-query P17）的 SQL 形状测试。
 *
 * 关键形状：tenant_code 过滤 + action=LOGIN + result=SUCCESS + group by username +
 * max(created_at)。
 */
class LastSuccessfulLoginAggregateQueryTest {

    private val table = SysLogs.SYS_LOGS

    private class CapturingProvider(
        private val table: SysLogs
    ) : MockDataProvider {
        var lastSql: String? = null

        override fun execute(ctx: MockExecuteContext): Array<MockResult> {
            lastSql = ctx.sql().lowercase().replace("`", "")
            val result = DSL.using(SQLDialect.MYSQL).newResult(*table.fields())
            return arrayOf(MockResult(0, result))
        }
    }

    private fun newService(provider: CapturingProvider): AuditLogServiceImpl {
        val dsl: DSLContext = DSL.using(MockConnection(provider), SQLDialect.MYSQL)
        return AuditLogServiceImpl(
            dsl = dsl,
            identifierResolver = mock(AuditIdentifierResolver::class.java),
            snowflakeIdGenerator = mock(SnowflakeIdGenerator::class.java),
            subjectResolver = mock(AuditSubjectResolver::class.java)
        )
    }

    @Test
    fun `aggregate filters login success per tenant and groups by username`() {
        val provider = CapturingProvider(table)
        val service = newService(provider)

        service.findLastSuccessfulLogins("t-01")

        val sql = provider.lastSql.orEmpty()
        assertTrue(sql.contains("tenant_code"), "实际 SQL: $sql")
        assertTrue(sql.contains("action"), "实际 SQL: $sql")
        assertTrue(sql.contains("result"), "实际 SQL: $sql")
        assertTrue(sql.contains("max(sys_logs.created_at)"), "实际 SQL: $sql")
        assertTrue(sql.contains("group by"), "实际 SQL: $sql")
    }

    @Test
    fun `blank tenant code short circuits without query`() {
        val provider = CapturingProvider(table)
        val service = newService(provider)

        val result = service.findLastSuccessfulLogins("  ")

        assertTrue(result.isEmpty())
        assertTrue(provider.lastSql == null, "空租户码不应发起查询")
    }
}
