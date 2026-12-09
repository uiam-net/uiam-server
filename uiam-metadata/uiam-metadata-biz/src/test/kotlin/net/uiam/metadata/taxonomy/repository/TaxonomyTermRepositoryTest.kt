package net.uiam.metadata.taxonomy.repository

import org.jooq.Record
import org.jooq.impl.DSL
import org.jooq.tools.jdbc.MockConnection
import org.jooq.tools.jdbc.MockDataProvider
import org.jooq.tools.jdbc.MockExecuteContext
import org.jooq.tools.jdbc.MockResult
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import net.uiam.db.tables.MetadataTaxonomyTerms
import net.uiam.metadata.taxonomy.domain.entity.TaxonomyTermEntity
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import java.time.Instant

/**
 * TaxonomyTermRepository unit tests（MockConnection 模式，同 AttributeRepositoryTest）。
 *
 * 驱动真实 jOOQ 渲染路径：断言渲染 SQL（小写、去反引号）与绑定值，
 * 覆盖租户/空间/taxonomy 谓词、insert 回填（snowflake + uuid）、物理删除条件。
 *
 * **DB coverage gap:** 不在真实 MySQL/PostgreSQL 上执行，方言语义未在此验证。
 */
class TaxonomyTermRepositoryTest {

    private val table = MetadataTaxonomyTerms.METADATA_TAXONOMY_TERMS

    private val snowflake = SnowflakeIdGenerator(workerId = 1, epoch = Instant.parse("2026-01-01T00:00:00Z"))

    /**
     * 捕获最后执行的 SQL/绑定并返回罐头结果：SELECT -> 空；INSERT/UPDATE/DELETE -> 1 行受影响。
     */
    private class CapturingProvider : MockDataProvider {
        var lastSql: String? = null
        var lastBinds: List<Any?> = emptyList()

        override fun execute(ctx: MockExecuteContext): Array<MockResult> {
            lastSql = ctx.sql().lowercase().replace("`", "")
            lastBinds = ctx.bindings()?.toList().orEmpty()
            val sqlLower = ctx.sql().trim().lowercase()
            return when {
                sqlLower.startsWith("select count") -> {
                    val dsl = DSL.using(org.jooq.SQLDialect.MYSQL)
                    val countField = DSL.field("count", Int::class.java)
                    val result = dsl.newResult(countField)
                    val rec = dsl.newRecord(countField)
                    rec.setValue(countField, 0)
                    result.add(rec)
                    arrayOf(MockResult(1, result))
                }
                sqlLower.startsWith("select") -> {
                    val dsl = DSL.using(org.jooq.SQLDialect.MYSQL)
                    arrayOf(MockResult(0, dsl.newResult()))
                }
                else -> arrayOf(MockResult(1, null))
            }
        }
    }

    private fun newRepo(provider: CapturingProvider): TaxonomyTermRepository =
        TaxonomyTermRepository(DSL.using(MockConnection(provider), org.jooq.SQLDialect.MYSQL), snowflake)

    // ----------------------------------------------------------------------
    // findByUuid — 租户/空间/taxonomy 谓词
    // ----------------------------------------------------------------------

    @Test
    fun `findByUuid filters tenant space and taxonomy`() {
        val provider = CapturingProvider()
        val repo = newRepo(provider)

        repo.findByUuid(9L, 77L, "dict", "term-uuid")

        val sql = provider.lastSql!!
        assertTrue(sql.contains("metadata_taxonomy_terms"))
        assertTrue(sql.contains("tenant_id = ?"))
        assertTrue(sql.contains("space_id = ?"))
        assertTrue(sql.contains("taxonomy = ?"))
        assertTrue(sql.contains("\"uuid\" = ?") || sql.contains("uuid = ?"))
        assertEquals(listOf("9", "77", "dict", "term-uuid", "1"), provider.lastBinds.map { it.toString() })
    }

    // ----------------------------------------------------------------------
    // insert — snowflake/uuid/时间戳回填
    // ----------------------------------------------------------------------

    @Test
    fun `insert backfills id uuid and timestamps`() {
        val provider = CapturingProvider()
        val repo = newRepo(provider)

        val entity = TaxonomyTermEntity(
            tenantId = 9L,
            spaceId = 77L,
            taxonomy = "dict",
            name = "根词条"
        )
        repo.insert(entity)

        val sql = provider.lastSql!!
        assertTrue(sql.startsWith("insert into metadata_taxonomy_terms"))
        // snowflake id 与 uuid 由仓储回填（实体被原地补全），并以绑定参数出现
        assertNotNull(entity.id)
        assertTrue(entity.id!! > 0)
        assertEquals(36, entity.uuid!!.length)
        assertTrue(provider.lastBinds.contains(entity.id))
        assertTrue(provider.lastBinds.contains(entity.uuid))
        assertTrue(provider.lastBinds.contains(9L))
        assertTrue(provider.lastBinds.contains(77L))
        assertTrue(provider.lastBinds.contains("dict"))
        assertTrue(provider.lastBinds.contains("根词条"))
    }

    // ----------------------------------------------------------------------
    // deleteById — 物理删除 + 作用域谓词
    // ----------------------------------------------------------------------

    @Test
    fun `deleteById scopes tenant space and id`() {
        val provider = CapturingProvider()
        val repo = newRepo(provider)

        repo.deleteById(9L, 77L, 500L)

        val sql = provider.lastSql!!
        assertTrue(sql.startsWith("delete from metadata_taxonomy_terms"))
        assertTrue(sql.contains("tenant_id = ?"))
        assertTrue(sql.contains("space_id = ?"))
        assertTrue(sql.contains("id = ?"))
        assertEquals(listOf("9", "77", "500"), provider.lastBinds.map { it.toString() })
    }

    // ----------------------------------------------------------------------
    // existsByParentId — count 谓词
    // ----------------------------------------------------------------------

    @Test
    fun `existsByParentId scopes parent and taxonomy`() {
        val provider = CapturingProvider()
        val repo = newRepo(provider)

        repo.existsByParentId(9L, 77L, "dict", 500L)

        val sql = provider.lastSql!!
        assertTrue(sql.contains("count(*)"))
        assertTrue(sql.contains("parent_id = ?"))
        assertTrue(sql.contains("taxonomy = ?"))
        assertEquals(listOf("9", "77", "dict", "500"), provider.lastBinds.map { it.toString() })
    }
}
