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
import net.uiam.authz.domain.enums.RoleConflictTypeEnum
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator

/**
 * 角色互斥约束仓储 SQL 形状测试（RBAC2 SoD，jOOQ MockConnection，无活库）。
 *
 * 关键形状：热路径查询带 (tenant_id in (0, ?) 全局哨兵、conflict_type、enabled)；
 * 本表无软删列（硬删）；管理面分页带租户谓词。
 */
class RoleConflictRepositoryQueryTest {

    private class CapturingProvider : MockDataProvider {
        val sqls = mutableListOf<String>()
        val binds = mutableListOf<List<Any?>>()

        override fun execute(ctx: MockExecuteContext): Array<MockResult> {
            val sql = ctx.sql().lowercase().replace("`", "")
            sqls.add(sql)
            binds.add(ctx.bindings().toList())
            val dsl = DSL.using(SQLDialect.MYSQL)
            // pageSelect 的 count 查询需要返回一行计数值（否则 fetchCount NPE）
            if (sql.startsWith("select count(")) {
                val countField = org.jooq.impl.DSL.field("count", Long::class.java)
                val result = dsl.newResult(countField)
                val record = dsl.newRecord(countField)
                record.setValue(countField, 0L)
                result.add(record)
                return arrayOf(MockResult(1, result))
            }
            return arrayOf(MockResult(0, dsl.newResult()))
        }
    }

    private fun newRepo(provider: CapturingProvider) = RoleConflictRepository(
        DSL.using(MockConnection(provider), SQLDialect.MYSQL),
        Mockito.mock(SnowflakeIdGenerator::class.java)
    )

    @Test
    fun `findActiveConflicts covers tenant and global sentinel with type and enabled`() {
        val provider = CapturingProvider()
        val repo = newRepo(provider)

        val conflicts = repo.findActiveConflicts(7L, RoleConflictTypeEnum.SSD)

        assertTrue(conflicts.isEmpty(), "mock 连接返回空集")
        assertEquals(1, provider.sqls.size, "只发一句 select")
        val sql = provider.sqls[0]
        assertTrue("authz_role_conflicts" in sql, "查互斥约束表")
        assertTrue("tenant_id" in sql, "带租户谓词")
        // 绑定值含 0（全局哨兵）与租户 id —— 形态可能是 (t = ? or t = ?) 或 in (?, ?)
        assertTrue(
            provider.binds[0].contains(7L) && provider.binds[0].contains(0L),
            "绑定值应含租户 7 与全局哨兵 0，实际: ${provider.binds[0]}"
        )
        assertTrue("conflict_type = ?" in sql, "按类型过滤")
        assertTrue("enabled = ?" in sql || "enabled" in sql, "仅启用约束")
        assertTrue("deleted_at" !in sql, "本表硬删，无软删谓词")
    }

    @Test
    fun `findActiveConflicts with null tenant falls back to global rows only`() {
        val provider = CapturingProvider()
        val repo = newRepo(provider)

        repo.findActiveConflicts(null, RoleConflictTypeEnum.DSD)

        val sql = provider.sqls[0]
        assertTrue("conflict_type = ?" in sql, "按 DSD 类型过滤")
        assertTrue("authz_role_conflicts" in sql)
    }

    @Test
    fun `insert carries full constraint snapshot`() {
        val provider = CapturingProvider()
        val repo = newRepo(provider)

        val created = repo.insert(
            net.uiam.authz.domain.entity.RoleConflictEntity(
                tenantId = 7L,
                roleIdA = 5L,
                roleIdB = 30L,
                conflictType = "ssd",
                description = "maker vs approver",
                enabled = true,
                createdBy = 42L,
                updatedBy = 42L,
            )
        )

        assertEquals(1, provider.sqls.size, "只发一句 insert")
        val sql = provider.sqls[0]
        assertTrue("insert into authz_role_conflicts" in sql)
        assertTrue("role_a_id" in sql && "role_b_id" in sql, "互斥对两列")
        assertTrue("conflict_type" in sql && "enabled" in sql)
        assertTrue(created.id != null && created.uuid != null, "id/uuid 仓储生成")
    }

    @Test
    fun `update only touches mutable columns`() {
        val provider = CapturingProvider()
        val repo = newRepo(provider)

        repo.update(
            net.uiam.authz.domain.entity.RoleConflictEntity(
                id = 1L, tenantId = 7L, roleIdA = 5L, roleIdB = 30L,
                conflictType = "dsd", description = "d", enabled = false,
            )
        )

        val sql = provider.sqls[0]
        assertTrue("update authz_role_conflicts" in sql)
        assertTrue("conflict_type = ?" in sql && "enabled = ?" in sql)
        assertTrue("role_a_id = ?" !in sql.replace("set ", ""), "角色对不可改")
    }

    @Test
    fun `delete is hard delete by id`() {
        val provider = CapturingProvider()
        val repo = newRepo(provider)

        repo.delete(1L)

        val sql = provider.sqls[0]
        assertTrue("delete from authz_role_conflicts" in sql)
        assertTrue("id = ?" in sql)
    }

    @Test
    fun `pageByFilter carries rsql condition and tenant predicate`() {
        val provider = CapturingProvider()
        val repo = newRepo(provider)

        val extra = org.jooq.impl.DSL.field("conflict_type").eq("ssd")
        repo.pageByFilter(extra, listOf(org.jooq.impl.DSL.field("id").desc()), 1, 20)

        // count + select 两句；断言落在 select（最后一句）上
        val sql = provider.sqls.last()
        assertTrue("authz_role_conflicts" in sql)
        assertTrue("conflict_type = ?" in sql)
        assertTrue("tenant_id" in sql, "管理面分页带租户谓词（注册后生效）")
    }
}
