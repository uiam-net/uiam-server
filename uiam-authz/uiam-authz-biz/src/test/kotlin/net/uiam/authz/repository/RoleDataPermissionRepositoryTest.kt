package net.uiam.authz.repository

import org.jooq.impl.DSL
import org.jooq.tools.jdbc.MockConnection
import org.jooq.tools.jdbc.MockDataProvider
import org.jooq.tools.jdbc.MockExecuteContext
import org.jooq.tools.jdbc.MockResult
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import net.uiam.authz.domain.entity.RoleDataPermissionEntity
import net.uiam.authz.domain.enums.DataScopeEnum
import net.uiam.db.tables.AuthzRoleDataPermissions
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tools.jackson.databind.ObjectMapper
import java.time.Instant
import java.time.LocalDateTime

/**
 * 数据范围落库/回读单测（数据权限 C1）。
 *
 * 通过真实 [org.jooq.DSLContext] + jOOQ 内存 [MockDataProvider] 驱动仓储
 * （无 Docker / 实库，与 UserGroupMemberRepositoryFindGroupIdsTest 同型）。
 * 验证：通用档删旧插新的 SQL 形状与绑定值、CUSTOM 空集不落行、
 * 批量查询行映射、decodeOrgUuids 的 JSON 往返与容错。
 */
class RoleDataPermissionRepositoryTest {

    private val table = AuthzRoleDataPermissions.AUTHZ_ROLE_DATA_PERMISSIONS

    private val snowflake = SnowflakeIdGenerator(
        workerId = 1, epoch = Instant.parse("2026-01-01T00:00:00Z")
    )

    private val mapper = ObjectMapper()

    private class CapturingProvider(
        val table: AuthzRoleDataPermissions,
    ) : MockDataProvider {

        class Executed(val sql: String, val binds: List<Any?>)

        val executed = mutableListOf<Executed>()

        /** 预设：SELECT 返回的行（roleId → scopeType/scopeValue） */
        var selectRows: List<Triple<Long, String, String?>> = emptyList()

        override fun execute(ctx: MockExecuteContext): Array<MockResult> {
            val sqlLower = ctx.sql().trim().lowercase().replace("`", "")
            executed += Executed(sqlLower, ctx.bindings()?.toList().orEmpty())
            return if (sqlLower.startsWith("select")) {
                val result = DSL.using(SQL_DIALECT).newResult(
                    table.ID, table.UUID, table.TENANT_ID, table.ROLE_ID,
                    table.RESOURCE_TYPE, table.SCOPE_TYPE, table.SCOPE_VALUE,
                    table.CREATED_BY, table.CREATED_AT, table.UPDATED_AT
                )
                selectRows.forEach { (roleId, scopeType, scopeValue) ->
                    val rec = DSL.using(SQL_DIALECT).newRecord(
                        table.ID, table.UUID, table.TENANT_ID, table.ROLE_ID,
                        table.RESOURCE_TYPE, table.SCOPE_TYPE, table.SCOPE_VALUE,
                        table.CREATED_BY, table.CREATED_AT, table.UPDATED_AT
                    )
                    rec.set(table.ID, roleId * 10)
                    rec.set(table.UUID, "dp-uuid-$roleId")
                    rec.set(table.TENANT_ID, 200L)
                    rec.set(table.ROLE_ID, roleId)
                    rec.set(table.RESOURCE_TYPE, RoleDataPermissionEntity.RESOURCE_TYPE_ALL)
                    rec.set(table.SCOPE_TYPE, scopeType)
                    rec.set(table.SCOPE_VALUE, scopeValue)
                    rec.set(table.CREATED_BY, 9L)
                    rec.set(table.CREATED_AT, LocalDateTime.of(2026, 11, 1, 0, 0))
                    rec.set(table.UPDATED_AT, LocalDateTime.of(2026, 11, 1, 0, 0))
                    result.add(rec)
                }
                arrayOf(MockResult(selectRows.size, result))
            } else {
                arrayOf(MockResult(0, null))
            }
        }
    }

    private fun newRepo(provider: CapturingProvider): RoleDataPermissionRepository {
        val dsl = DSL.using(MockConnection(provider), SQL_DIALECT)
        return RoleDataPermissionRepository(dsl, mapper, snowflake)
    }

    // ========== replaceGenericScope：删旧插新 ==========

    @Test
    fun `replaceGenericScope renders delete then insert with generic tier binds`() {
        val provider = CapturingProvider(table)
        val repo = newRepo(provider)

        repo.replaceGenericScope(
            roleId = 101L, tenantId = 200L, scope = DataScopeEnum.SELF,
            orgUuids = emptyList(), operatorId = 9L
        )

        assertEquals(2, provider.executed.size, "应为删旧+插新两条语句")
        val (delete, insert) = provider.executed
        assertTrue(delete.sql.startsWith("delete"), "首条应为 DELETE; sql=${delete.sql}")
        assertTrue(delete.sql.contains("authz_role_data_permissions"), delete.sql)
        assertTrue(delete.binds.contains(101L), "DELETE 应绑定 roleId; binds=${delete.binds}")

        assertTrue(insert.sql.startsWith("insert"), "次条应为 INSERT; sql=${insert.sql}")
        assertEquals(RoleDataPermissionEntity.RESOURCE_TYPE_ALL, insert.binds.first { it == "*" }, "通用档 resource_type='*'")
        assertEquals("SELF", insert.binds.first { it == "SELF" }, "scope_type 绑定枚举 name")
        assertTrue(insert.binds.contains(101L), "INSERT 应绑定 roleId")
        assertTrue(insert.binds.contains(200L), "INSERT 应绑定 tenantId")
    }

    @Test
    fun `replaceGenericScope custom encodes org uuid json array`() {
        val provider = CapturingProvider(table)
        val repo = newRepo(provider)

        repo.replaceGenericScope(
            roleId = 102L, tenantId = 200L, scope = DataScopeEnum.CUSTOM,
            orgUuids = listOf("org-1", "org-2"), operatorId = 9L
        )

        val insert = provider.executed.last()
        assertTrue(insert.sql.startsWith("insert"), insert.sql)
        assertEquals(
            """["org-1","org-2"]""",
            insert.binds.first { it is String && it.startsWith("[") },
            "CUSTOM 的 scope_value 应为组织 uuid JSON 数组"
        )
    }

    @Test
    fun `replaceGenericScope custom without orgs writes no row`() {
        val provider = CapturingProvider(table)
        val repo = newRepo(provider)

        repo.replaceGenericScope(
            roleId = 103L, tenantId = 200L, scope = DataScopeEnum.CUSTOM,
            orgUuids = emptyList(), operatorId = 9L
        )

        assertEquals(1, provider.executed.size, "CUSTOM 空集只清不写（读取侧按 SELF 兜底）")
        assertTrue(provider.executed.single().sql.startsWith("delete"))
    }

    // ========== findByRoleIds：行映射 ==========

    @Test
    fun `findByRoleIds maps rows keyed by role id`() {
        val provider = CapturingProvider(table).apply {
            selectRows = listOf(
                Triple(101L, "SELF", null),
                Triple(102L, "CUSTOM", """["org-1","org-2"]""")
            )
        }
        val repo = newRepo(provider)

        val result = repo.findByRoleIds(listOf(101L, 102L, 103L))

        assertEquals(setOf(101L, 102L), result.keys, "未配置的角色不在 map 中")
        assertEquals(DataScopeEnum.SELF, result[101L]?.toScopeEnum())
        assertEquals(DataScopeEnum.CUSTOM, result[102L]?.toScopeEnum())
        assertEquals("dp-uuid-102", result[102L]?.uuid)

        val sql = provider.executed.single().sql
        assertTrue(sql.contains("authz_role_data_permissions"), sql)
        assertTrue(sql.contains("role_id in"), sql)
        assertTrue(sql.contains("resource_type ="), sql)
    }

    @Test
    fun `findByRoleIds with empty input skips query`() {
        val provider = CapturingProvider(table)
        val repo = newRepo(provider)

        assertTrue(repo.findByRoleIds(emptyList()).isEmpty())
        assertTrue(provider.executed.isEmpty(), "空入参不应发 SQL")
    }

    // ========== decodeOrgUuids：JSON 往返与容错 ==========

    @Test
    fun `decodeOrgUuids round trips custom org list`() {
        val repo = newRepo(CapturingProvider(table))
        val entity = RoleDataPermissionEntity(
            id = 1L, roleId = 102L, resourceType = "*",
            scopeType = "CUSTOM", scopeValue = """["org-1","org-2","org-3"]"""
        )

        assertEquals(listOf("org-1", "org-2", "org-3"), repo.decodeOrgUuids(entity))
    }

    @Test
    fun `decodeOrgUuids returns empty for null non-custom and corrupted values`() {
        val repo = newRepo(CapturingProvider(table))

        assertTrue(repo.decodeOrgUuids(null).isEmpty(), "null 实体 → 空表")
        assertTrue(
            repo.decodeOrgUuids(
                RoleDataPermissionEntity(scopeType = "SELF", scopeValue = """["org-1"]""")
            ).isEmpty(),
            "非 CUSTOM → 空表"
        )
        assertTrue(
            repo.decodeOrgUuids(
                RoleDataPermissionEntity(scopeType = "CUSTOM", scopeValue = "not-json{")
            ).isEmpty(),
            "损坏 JSON → 空表（fail-safe）"
        )
        assertTrue(
            repo.decodeOrgUuids(
                RoleDataPermissionEntity(scopeType = "CUSTOM", scopeValue = null)
            ).isEmpty(),
            "CUSTOM 无 scope_value → 空表"
        )
    }

    // ========== deleteByRoleId：角色删除级联 ==========

    @Test
    fun `deleteByRoleId renders delete filtered by role`() {
        val provider = CapturingProvider(table)
        val repo = newRepo(provider)

        repo.deleteByRoleId(101L)

        val delete = provider.executed.single()
        assertTrue(delete.sql.startsWith("delete"), delete.sql)
        assertTrue(delete.binds.contains(101L), "应绑定 roleId; binds=${delete.binds}")
    }

    private companion object {
        @JvmField
        val SQL_DIALECT: org.jooq.SQLDialect = org.jooq.SQLDialect.MYSQL
    }
}
