package net.uiam.metadata.attribute.repository

import org.jooq.DSLContext
import org.jooq.Record
import org.jooq.impl.DSL
import org.jooq.tools.jdbc.MockConnection
import org.jooq.tools.jdbc.MockDataProvider
import org.jooq.tools.jdbc.MockExecuteContext
import org.jooq.tools.jdbc.MockResult
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import net.uiam.metadata.attribute.domain.entity.AttributeRolePermissionEntity
import net.uiam.db.tables.MetadataAttributeRolePermissions
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import java.time.Instant
import java.time.LocalDateTime

/**
 * AttributeRolePermissionRepository unit tests（MockConnection 模式，同 AttributeRepositoryTest）。
 *
 * 表为物理删除语义（无 deleted_at）：断言渲染 SQL 不含软删谓词、
 * upsert 走 select-then-insert/update（无方言级 upsert 语法）、
 * delete 直接 `delete from metadata_attribute_role_permissions`。
 *
 * **DB coverage gap:** 不在真实 MySQL/PostgreSQL 上执行，方言语义未在此验证。
 */
class AttributeRolePermissionRepositoryTest {

    private val table = MetadataAttributeRolePermissions.METADATA_ATTRIBUTE_ROLE_PERMISSIONS

    private val snowflake = SnowflakeIdGenerator(workerId = 1, epoch = Instant.parse("2026-01-01T00:00:00Z"))

    /**
     * 捕获最后执行的 SQL/绑定并返回罐头结果：
     * SELECT -> 预加载行（默认空）；INSERT/UPDATE/DELETE -> 1 行受影响。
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
                // count 分支保持与 AttributeRepositoryTest 相同形状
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

    private fun newRepo(provider: CapturingProvider): AttributeRolePermissionRepository =
        AttributeRolePermissionRepository(DSL.using(MockConnection(provider), org.jooq.SQLDialect.MYSQL), snowflake)

    private fun permRecord(dsl: DSLContext, id: Long, roleId: Long, visible: Boolean, editable: Boolean): Record {
        val rec = dsl.newRecord(table)
        rec.set(table.ID, id)
        rec.set(table.TENANT_ID, 9L)
        rec.set(table.SPACE_ID, 77L)
        rec.set(table.FIELD_ID, 1L)
        rec.set(table.ROLE_ID, roleId)
        rec.set(table.VISIBLE, visible)
        rec.set(table.EDITABLE, editable)
        rec.set(table.CREATED_BY, 55L)
        rec.set(table.CREATED_AT, LocalDateTime.of(2026, 8, 28, 12, 0))
        return rec
    }

    // ----------------------------------------------------------------------
    // listByFieldAndRoles — role_id in + 租户/空间基线（无软删谓词）
    // ----------------------------------------------------------------------

    @Test
    fun `listByFieldAndRoles renders role_id in with tenant space binds and no soft-delete predicate`() {
        val provider = CapturingProvider(table)
        val repo = newRepo(provider)
        repo.listByFieldAndRoles(9L, 77L, 1L, listOf(101L, 102L))
        val sql = provider.lastSql!!
        assertTrue(sql.contains("role_id in"), "expected IN filter; sql=$sql")
        assertTrue(sql.contains("tenant_id"), "expected tenant filter; sql=$sql")
        assertTrue(sql.contains("space_id"), "expected space filter; sql=$sql")
        assertFalse(sql.contains("deleted_at"), "physical-delete table must not carry soft-delete predicate; sql=$sql")
        for (bind in listOf<Any?>(9L, 77L, 1L, 101L, 102L)) {
            assertTrue(provider.lastBinds.contains(bind), "expected bind $bind; binds=${provider.lastBinds}")
        }
    }

    @Test
    fun `listByFieldAndRoles with empty input returns empty list without querying`() {
        val provider = CapturingProvider(table)
        val repo = newRepo(provider)
        val result = repo.listByFieldAndRoles(9L, 77L, 1L, emptyList())
        assertTrue(result.isEmpty())
        assertNull(provider.lastSql, "should not hit DB for empty input; sql=${provider.lastSql}")
    }

    // ----------------------------------------------------------------------
    // listByFieldId — 映射覆盖全部 9 列
    // ----------------------------------------------------------------------

    @Test
    fun `listByFieldId maps all nine entity columns`() {
        val provider = CapturingProvider(table)
        val repo = newRepo(provider)
        val dsl = DSL.using(MockConnection(provider), org.jooq.SQLDialect.MYSQL)
        provider.loadSelectRows(listOf(permRecord(dsl, id = 11, roleId = 101, visible = false, editable = true)))
        val rows = repo.listByFieldId(9L, 77L, 1L)
        assertEquals(1, rows.size)
        val e = rows[0]
        assertEquals(11L, e.id)
        assertEquals(9L, e.tenantId)
        assertEquals(77L, e.spaceId)
        assertEquals(1L, e.fieldId)
        assertEquals(101L, e.roleId)
        assertEquals(false, e.visible)
        assertEquals(true, e.editable)
        assertEquals(55L, e.createdBy)
        assertTrue(e.createdAt != null, "createdAt must be mapped")
        val sql = provider.lastSql!!
        assertTrue(sql.contains("field_id"), "expected field_id filter; sql=$sql")
        assertFalse(sql.contains("deleted_at"), "physical-delete table must not carry soft-delete predicate; sql=$sql")
    }

    // ----------------------------------------------------------------------
    // upsert — 无既有行 -> INSERT（回填 snowflake id）
    // ----------------------------------------------------------------------

    @Test
    fun `upsert with no existing row renders INSERT and fills snowflake id`() {
        val provider = CapturingProvider(table)
        val repo = newRepo(provider)
        val e = AttributeRolePermissionEntity(
            tenantId = 9L, spaceId = 77L, fieldId = 1L, roleId = 101L,
            visible = false, editable = false
        )
        val rows = repo.upsert(e)
        assertEquals(1, rows)
        assertTrue(e.id != null, "snowflake id must be filled on insert path")
        assertTrue(e.createdAt != null, "createdAt must be filled on insert path")
        val sql = provider.lastSql!!
        assertTrue(sql.startsWith("insert"), "expected INSERT; sql=$sql")
        assertTrue(sql.contains("metadata_attribute_role_permissions"), "wrong table; sql=$sql")
        assertFalse(sql.contains("on conflict"), "no dialect-specific upsert syntax; sql=$sql")
        assertFalse(sql.contains("on duplicate"), "no dialect-specific upsert syntax; sql=$sql")
    }

    // ----------------------------------------------------------------------
    // upsert — 既有行 -> UPDATE（四键列绑定）
    // ----------------------------------------------------------------------

    @Test
    fun `upsert with existing row renders UPDATE keyed on all four columns`() {
        val provider = CapturingProvider(table)
        val repo = newRepo(provider)
        val dsl = DSL.using(MockConnection(provider), org.jooq.SQLDialect.MYSQL)
        provider.loadSelectRows(listOf(permRecord(dsl, id = 11, roleId = 101, visible = true, editable = true)))
        val e = AttributeRolePermissionEntity(
            tenantId = 9L, spaceId = 77L, fieldId = 1L, roleId = 101L,
            visible = false, editable = false
        )
        val rows = repo.upsert(e)
        assertEquals(1, rows)
        val sql = provider.lastSql!!
        assertTrue(sql.startsWith("update"), "expected UPDATE; sql=$sql")
        assertTrue(sql.contains("visible"), "must set visible; sql=$sql")
        assertTrue(sql.contains("editable"), "must set editable; sql=$sql")
        // 四键列绑定: tenant / space / field / role
        for (bind in listOf<Any?>(9L, 77L, 1L, 101L)) {
            assertTrue(provider.lastBinds.contains(bind), "expected key bind $bind; binds=${provider.lastBinds}")
        }
    }

    // ----------------------------------------------------------------------
    // deleteByFieldAndRole — 物理删
    // ----------------------------------------------------------------------

    @Test
    fun `deleteByFieldAndRole renders physical delete from metadata_attribute_role_permissions`() {
        val provider = CapturingProvider(table)
        val repo = newRepo(provider)
        val deleted = repo.deleteByFieldAndRole(9L, 77L, 1L, 101L)
        assertEquals(1, deleted)
        val sql = provider.lastSql!!
        assertTrue(sql.startsWith("delete from"), "expected physical DELETE; sql=$sql")
        assertTrue(sql.contains("metadata_attribute_role_permissions"), "wrong table; sql=$sql")
        for (bind in listOf<Any?>(9L, 77L, 1L, 101L)) {
            assertTrue(provider.lastBinds.contains(bind), "expected bind $bind; binds=${provider.lastBinds}")
        }
        assertFalse(sql.contains("deleted_at"), "must be physical delete, not soft delete; sql=$sql")
    }

    // ----------------------------------------------------------------------
    // deleteByFieldId — 物理删（字段级联）
    // ----------------------------------------------------------------------

    @Test
    fun `deleteByFieldId renders physical delete with field_id bind`() {
        val provider = CapturingProvider(table)
        val repo = newRepo(provider)
        val deleted = repo.deleteByFieldId(9L, 77L, 1L)
        assertEquals(1, deleted)
        val sql = provider.lastSql!!
        assertTrue(sql.startsWith("delete from"), "expected physical DELETE; sql=$sql")
        assertTrue(sql.contains("metadata_attribute_role_permissions"), "wrong table; sql=$sql")
        assertTrue(provider.lastBinds.contains(1L), "expected field_id bind; binds=${provider.lastBinds}")
        assertTrue(provider.lastBinds.contains(9L), "expected tenant bind; binds=${provider.lastBinds}")
        assertTrue(provider.lastBinds.contains(77L), "expected space bind; binds=${provider.lastBinds}")
        assertFalse(sql.contains("deleted_at"), "must be physical delete, not soft delete; sql=$sql")
    }
}
