package net.uiam.metadata.attribute.repository

import org.jooq.DSLContext
import org.jooq.Record
import org.jooq.impl.DSL
import org.jooq.tools.jdbc.MockConnection
import org.jooq.tools.jdbc.MockDataProvider
import org.jooq.tools.jdbc.MockExecuteContext
import org.jooq.tools.jdbc.MockResult
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import net.uiam.metadata.attribute.domain.entity.AttributeEntity
import net.uiam.metadata.attribute.domain.entity.AttributeOptionEntity
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import net.uiam.db.tables.MetadataAttributeOptions
import net.uiam.db.tables.MetadataAttributes
import java.time.Instant

/**
 * AttributeRepository unit tests（MockConnection 模式，同 AppAccessPolicyRepositoryTest）。
 *
 * 驱动真实 jOOQ 渲染路径：断言渲染 SQL（小写、去反引号）与绑定值，
 * 覆盖租户/空间/软删谓词、insert 回填、分页 like、排序更新与选项分组。
 *
 * **DB coverage gap:** 不在真实 MySQL/PostgreSQL 上执行，方言语义未在此验证。
 */
class AttributeRepositoryTest {

    private val table = MetadataAttributes.METADATA_ATTRIBUTES
    private val optionTable = MetadataAttributeOptions.METADATA_ATTRIBUTE_OPTIONS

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

    private fun newRepo(provider: CapturingProvider): AttributeRepository =
        AttributeRepository(DSL.using(MockConnection(provider), org.jooq.SQLDialect.MYSQL), snowflake)

    private fun optionRecord(dsl: DSLContext, id: Long, fieldId: Long, optionValue: String): Record {
        val rec = dsl.newRecord(optionTable)
        rec.set(optionTable.ID, id)
        rec.set(optionTable.UUID, "01900000-0000-7000-8000-00000000000$id")
        rec.set(optionTable.TENANT_ID, 9L)
        rec.set(optionTable.SPACE_ID, 77L)
        rec.set(optionTable.FIELD_ID, fieldId)
        rec.set(optionTable.OPTION_LABEL, optionValue)
        rec.set(optionTable.OPTION_VALUE, optionValue)
        rec.set(optionTable.SORT_ORDER, 0)
        return rec
    }

    // ----------------------------------------------------------------------
    // findByUuid — 租户/空间/软删谓词
    // ----------------------------------------------------------------------

    @Test
    fun `findByUuid filters tenant space and deleted_at`() {
        val provider = CapturingProvider(table)
        val repo = newRepo(provider)
        RequestContextTestSupport.withTenantSpace(9L, 77L) {
            repo.findByUuid("u-1")
        }
        val sql = provider.lastSql!!
        // 注意: select 列表也含 tenant_id/space_id 列名, contains 断言无判别力;
        // 判别力来自绑定值断言 —— 上下文租户/空间必须作为 WHERE 绑定出现。
        assertTrue(sql.contains("tenant_id"), "expected tenant filter; sql=$sql")
        assertTrue(sql.contains("space_id"), "expected space filter; sql=$sql")
        assertTrue(sql.contains("deleted_at is null"), "expected soft-delete filter; sql=$sql")
        assertTrue(provider.lastBinds.contains(9L), "expected context tenant bind; binds=${provider.lastBinds}")
        assertTrue(provider.lastBinds.contains(77L), "expected context space bind; binds=${provider.lastBinds}")
    }

    // ----------------------------------------------------------------------
    // findByFieldKey — 唯一性读路径
    // ----------------------------------------------------------------------

    @Test
    fun `findByFieldKey binds key and filters tenant space deleted_at`() {
        val provider = CapturingProvider(table)
        val repo = newRepo(provider)
        repo.findByFieldKey(9L, 77L, "vip_level")
        val sql = provider.lastSql!!
        assertTrue(sql.contains("field_key"), "expected field_key filter; sql=$sql")
        assertTrue(sql.contains("tenant_id"), "expected tenant filter; sql=$sql")
        assertTrue(sql.contains("space_id"), "expected space filter; sql=$sql")
        assertTrue(sql.contains("deleted_at is null"), "expected soft-delete filter; sql=$sql")
        assertTrue(provider.lastBinds.contains("vip_level"), "expected key bind; binds=${provider.lastBinds}")
        assertTrue(provider.lastBinds.contains(9L), "expected tenant bind; binds=${provider.lastBinds}")
        assertTrue(provider.lastBinds.contains(77L), "expected space bind; binds=${provider.lastBinds}")
    }

    // ----------------------------------------------------------------------
    // page — keyword like
    // ----------------------------------------------------------------------

    @Test
    fun `page uses pageSelect with keyword like on field_key and display_name`() {
        val provider = CapturingProvider(table)
        val repo = newRepo(provider)
        repo.page(9L, 77L, "会员", null, 1, 20)
        val sql = provider.lastSql!!
        assertTrue(sql.contains("like"), "expected keyword like; sql=$sql")
        assertTrue(sql.contains("field_key"), "expected field_key in like target; sql=$sql")
        assertTrue(sql.contains("display_name"), "expected display_name in like target; sql=$sql")
        assertTrue(provider.lastBinds.contains("%会员%"), "expected like pattern bind; binds=${provider.lastBinds}")
    }

    // ----------------------------------------------------------------------
    // insert — 回填 id/uuid
    // ----------------------------------------------------------------------

    @Test
    fun `insert fills snowflake id and uuid`() {
        val provider = CapturingProvider(table)
        val repo = newRepo(provider)
        val e = AttributeEntity(
            tenantId = 9L, spaceId = 77L, fieldKey = "vip_level", displayName = "会员等级",
            category = "custom", valueType = "select", filterable = true
        )
        repo.insert(e)
        assertEquals(true, e.id != null)
        assertEquals(true, e.uuid != null)
        assertTrue(provider.lastSql!!.startsWith("insert"), "expected INSERT; sql=${provider.lastSql}")
        assertTrue(provider.lastSql!!.contains("metadata_attributes"))
    }

    // ----------------------------------------------------------------------
    // softDelete — 软删形状
    // ----------------------------------------------------------------------

    @Test
    fun `softDelete emits guarded UPDATE not DELETE`() {
        val provider = CapturingProvider(table)
        val repo = newRepo(provider)
        val updated = repo.softDelete(123L, 99L)
        assertEquals(1, updated)
        val sql = provider.lastSql!!
        assertTrue(sql.startsWith("update"), "expected UPDATE; sql=$sql")
        assertTrue(sql.contains("deleted_at"), "must set deleted_at; sql=$sql")
        assertTrue(sql.contains("deleted_by"), "must set deleted_by; sql=$sql")
        assertTrue(sql.contains("deleted_at is null"), "expected idempotency guard; sql=$sql")
        assertTrue(sql.contains("id ="), "expected id filter; sql=$sql")
    }

    // ----------------------------------------------------------------------
    // updateSortOrders — 排序批量更新
    // ----------------------------------------------------------------------

    @Test
    fun `updateSortOrders emits UPDATE per entry with sort_order and updated_at`() {
        val provider = CapturingProvider(table)
        val repo = newRepo(provider)
        val total = repo.updateSortOrders(mapOf(1L to 2, 2L to 1))
        assertEquals(2, total)
        val sql = provider.lastSql!!
        assertTrue(sql.startsWith("update"), "expected UPDATE; sql=$sql")
        assertTrue(sql.contains("sort_order"), "must set sort_order; sql=$sql")
        assertTrue(sql.contains("updated_at"), "must set updated_at; sql=$sql")
    }

    // ----------------------------------------------------------------------
    // options — listOptionsByFieldIds 分组
    // ----------------------------------------------------------------------

    @Test
    fun `listOptionsByFieldIds with empty input returns empty map without querying`() {
        val provider = CapturingProvider(optionTable)
        val repo = newRepo(provider)
        val result = repo.listOptionsByFieldIds(emptyList())
        assertTrue(result.isEmpty())
        assertNull(provider.lastSql, "should not hit DB for empty input; sql=${provider.lastSql}")
    }

    @Test
    fun `listOptionsByFieldIds groups rows by field id`() {
        val provider = CapturingProvider(optionTable)
        val repo = newRepo(provider)
        val dsl = DSL.using(MockConnection(provider), org.jooq.SQLDialect.MYSQL)
        provider.loadSelectRows(
            listOf(
                optionRecord(dsl, id = 11, fieldId = 1, optionValue = "gold"),
                optionRecord(dsl, id = 12, fieldId = 1, optionValue = "silver"),
                optionRecord(dsl, id = 13, fieldId = 2, optionValue = "bronze"),
            )
        )
        val result = repo.listOptionsByFieldIds(listOf(1L, 2L))
        assertEquals(setOf(1L, 2L), result.keys)
        assertEquals(listOf("gold", "silver"), result[1L]!!.map { it.optionValue })
        assertEquals(listOf("bronze"), result[2L]!!.map { it.optionValue })
        val sql = provider.lastSql!!
        assertTrue(sql.contains("field_id in"), "expected IN filter; sql=$sql")
        assertTrue(sql.contains("deleted_at is null"), "expected soft-delete filter; sql=$sql")
    }

    // ----------------------------------------------------------------------
    // insertOption — 回填 id/uuid
    // ----------------------------------------------------------------------

    @Test
    fun `insertOption fills snowflake id and uuid`() {
        val provider = CapturingProvider(optionTable)
        val repo = newRepo(provider)
        val e = AttributeOptionEntity(
            tenantId = 9L, spaceId = 77L, fieldId = 1L, optionLabel = "金卡", optionValue = "gold"
        )
        val rows = repo.insertOption(e)
        assertEquals(1, rows)
        assertEquals(true, e.id != null)
        assertEquals(true, e.uuid != null)
        val sql = provider.lastSql!!
        assertTrue(sql.startsWith("insert"), "expected INSERT; sql=$sql")
        assertTrue(sql.contains("metadata_attribute_options"))
    }
}
