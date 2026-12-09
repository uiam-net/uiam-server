package net.uiam.audit.repository

import org.jooq.DSLContext
import org.jooq.SQLDialect
import org.jooq.impl.DSL
import org.jooq.tools.jdbc.MockConnection
import org.jooq.tools.jdbc.MockDataProvider
import org.jooq.tools.jdbc.MockExecuteContext
import org.jooq.tools.jdbc.MockResult
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import net.uiam.db.tables.SecurityRiskLabels

/**
 * 风险标签反查（identity-nl-query P17）的 SQL 形状测试。
 *
 * 关键形状：tenant_id + active + 未软删基线；label_code 仅在传入时出现。
 * 该表无租户哨兵，沿用既有显式 TENANT_ID.eq 写法。
 */
class RiskLabelReverseQueryTest {

    private val table = SecurityRiskLabels.SECURITY_RISK_LABELS

    private class CapturingProvider(
        private val table: SecurityRiskLabels
    ) : MockDataProvider {
        var lastSql: String? = null

        override fun execute(ctx: MockExecuteContext): Array<MockResult> {
            lastSql = ctx.sql().lowercase().replace("`", "")
            val result = DSL.using(SQLDialect.MYSQL).newResult(*table.fields())
            return arrayOf(MockResult(0, result))
        }
    }

    private fun newRepo(provider: CapturingProvider): RiskLabelRepository {
        val dsl: DSLContext = DSL.using(MockConnection(provider), SQLDialect.MYSQL)
        return RiskLabelRepository(dsl, mock(SnowflakeIdGenerator::class.java))
    }

    @Test
    fun `reverse query filters tenant active and label code`() {
        val provider = CapturingProvider(table)
        val repo = newRepo(provider)

        repo.listActiveByLabelCode(42L, "DEPARTING")

        val sql = provider.lastSql.orEmpty()
        assertTrue(sql.contains("tenant_id"))
        assertTrue(sql.contains("active"))
        assertTrue(sql.contains("label_code"))
        assertTrue(sql.contains("deleted_at is null"))
    }

    @Test
    fun `reverse query without label code returns all active labels`() {
        val provider = CapturingProvider(table)
        val repo = newRepo(provider)

        repo.listActiveByLabelCode(42L, null)

        val sql = provider.lastSql.orEmpty()
        assertTrue(sql.contains("tenant_id"))
        assertTrue(sql.contains("active"))
        assertFalse(
            sql.contains("label_code = ?"),
            "未指定标签时 where 不应渲染 label_code 谓词，实际 SQL: $sql"
        )
    }
}
