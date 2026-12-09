package net.uiam.authz.repository

import kotlin.test.assertEquals
import kotlin.test.assertTrue
import org.jooq.SQLDialect
import org.jooq.impl.DSL
import org.jooq.tools.jdbc.MockConnection
import org.jooq.tools.jdbc.MockDataProvider
import org.jooq.tools.jdbc.MockExecuteContext
import org.jooq.tools.jdbc.MockResult
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import net.uiam.authz.domain.entity.AbacPolicyEntity
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator

/**
 * ABAC 策略仓储 SQL 形状测试（多模型权限系统，jOOQ MockConnection，无活库）。
 *
 * 关键形状：热路径查询带 (tenant_id, enabled, deleted_at is null, space_id=? or space_id is null)；
 * 插入带全量快照列；软删带 deleted_at。
 */
class AbacPolicyRepositoryQueryTest {

    private class CapturingProvider : MockDataProvider {
        val sqls = mutableListOf<String>()

        override fun execute(ctx: MockExecuteContext): Array<MockResult> {
            val sql = ctx.sql().lowercase().replace("`", "")
            sqls.add(sql)
            return arrayOf(MockResult(0, DSL.using(SQLDialect.MYSQL).newResult()))
        }
    }

    private fun newRepo(provider: CapturingProvider) = AbacPolicyRepository(
        DSL.using(MockConnection(provider), SQLDialect.MYSQL),
        Mockito.mock(SnowflakeIdGenerator::class.java)
    )

    @Test
    fun `findActivePolicies scopes tenant enabled and space or global`() {
        val provider = CapturingProvider()
        val repo = newRepo(provider)

        val policies = repo.findActivePolicies(7L, 9L)

        assertTrue(policies.isEmpty(), "mock 连接返回空集")
        assertEquals(1, provider.sqls.size, "只发一句 select")
        val sql = provider.sqls[0]
        assertTrue("authz_abac_policies" in sql, "查策略表")
        assertTrue("tenant_id = ?" in sql, "带租户谓词")
        assertTrue("enabled = ?" in sql || "enabled" in sql, "仅启用策略")
        assertTrue("deleted_at is null" in sql, "排除软删")
        assertTrue("space_id is null" in sql, "含租户全局策略分支")
    }

    @Test
    fun `findActivePolicies with null space only matches global rows`() {
        val provider = CapturingProvider()
        val repo = newRepo(provider)

        repo.findActivePolicies(7L, null)

        val sql = provider.sqls[0]
        assertTrue("space_id is null" in sql, "null space 只匹配全局行")
        assertTrue("space_id = ?" !in sql, "不应带具体 space 等值条件")
    }

    @Test
    fun `insert carries full policy snapshot`() {
        val provider = CapturingProvider()
        val repo = newRepo(provider)

        val entity = AbacPolicyEntity(
            tenantId = 7L,
            spaceId = 9L,
            name = "财务只读",
            description = "财务部门可读",
            effect = "DENY",
            action = "doc:export",
            resourceType = "document",
            condition = "subject.department == 'finance'",
            enabled = true,
            createdBy = 42L,
            updatedBy = 42L,
        )
        val created = repo.insert(entity)

        assertEquals(1, provider.sqls.size, "只发一句 insert")
        val sql = provider.sqls[0]
        assertTrue("insert into authz_abac_policies" in sql)
        assertTrue("effect" in sql && "action" in sql && "condition" in sql, "策略字段齐全")
        assertTrue("created_by" in sql && "created_at" in sql, "审计字段齐全")
        assertEquals("DENY", created.effect)
        assertTrue(created.id != null && created.uuid != null, "仓储生成 id/uuid")
    }

    @Test
    fun `softDelete sets deleted_at`() {
        val provider = CapturingProvider()
        val repo = newRepo(provider)

        repo.softDelete(31L, by = 42L)

        assertEquals(1, provider.sqls.size)
        val sql = provider.sqls[0]
        assertTrue(sql.startsWith("update authz_abac_policies"))
        assertTrue("deleted_at" in sql && "deleted_by" in sql, "软删落删除人与时间")
        assertTrue("deleted_at is null" in sql, "守卫未删除行")
    }
}
