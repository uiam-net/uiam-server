package net.uiam.agent.outbound.repository

import org.jooq.DSLContext
import org.jooq.SQLDialect
import org.jooq.impl.DSL
import org.jooq.tools.jdbc.MockConnection
import org.jooq.tools.jdbc.MockDataProvider
import org.jooq.tools.jdbc.MockExecuteContext
import org.jooq.tools.jdbc.MockResult
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import net.uiam.db.tables.AuthzRolePermissions
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator

/**
 * `OutboundToolAuthzRepository` 裁切路径查询的 SQL 形状测试
 * （基建同 [AgentToolMissingDescriptionQueryTest] 的 MockConnection 捕获风格）。
 *
 * 关键安全形状（Task 9 fix round 1）：受限 PAT 的权限派生查询必须与角色解析
 * 查询（[OutboundToolAuthzRepository.resolveRoleIdsByUuids]，`tenant_id = ? OR tenant_id = 0`）
 * 同一租户语义——系统级角色（tenant_id=0）的权限行不得被租户谓词漏掉，
 * 否则 custom PAT 相对 full PAT 对同一角色静默降权。
 */
class OutboundToolAuthzRepositoryQueryShapeTest {

    private val rp = AuthzRolePermissions.AUTHZ_ROLE_PERMISSIONS

    private class CapturingProvider : MockDataProvider {
        var lastSql: String? = null

        override fun execute(ctx: MockExecuteContext): Array<MockResult> {
            lastSql = ctx.sql().lowercase().replace("`", "")
            val result = DSL.using(SQLDialect.MYSQL).newResult(*AuthzRolePermissions.AUTHZ_ROLE_PERMISSIONS.fields())
            return arrayOf(MockResult(0, result))
        }
    }

    private fun newRepo(provider: CapturingProvider): OutboundToolAuthzRepository {
        val dsl: DSLContext = DSL.using(MockConnection(provider), SQLDialect.MYSQL)
        // 查询路径不触达 ID 生成，mock 掉 Snowflake 依赖
        return OutboundToolAuthzRepository(dsl, Mockito.mock(SnowflakeIdGenerator::class.java))
    }

    @Test
    fun `findPermissionCodesByRoleIds admits tenant and system roles like role resolution`() {
        val provider = CapturingProvider()
        val repo = newRepo(provider)

        repo.findPermissionCodesByRoleIds(42L, setOf(11L, 777L))

        val sql = provider.lastSql.orEmpty()
        // 角色谓词：租户行 + 系统行（tenant_id = 0）双分支，与 resolveRoleIdsByUuids 对齐
        // （jOOQ 按表限定列名：`authz_role_permissions.tenant_id = ? or ...`）
        assertTrue(sql.contains("tenant_id = ? or"), "系统角色(tenant_id=0)权限行必须可达: $sql")
        assertTrue(
            Regex("tenant_id = \\?").containsMatchIn(sql) && sql.split("tenant_id = ?").size - 1 >= 2,
            "租户谓词必须为双分支（租户 + 系统级 tenant_id=0）: $sql"
        )
        assertTrue(sql.contains("role_id in"), "必须按裁切后的角色集合过滤: $sql")
        assertTrue(sql.contains("deleted_at is null"), "软删过滤必须在场: $sql")
        assertTrue(sql.contains("status = ?"), "权限行启用过滤必须在场: $sql")
    }
}
