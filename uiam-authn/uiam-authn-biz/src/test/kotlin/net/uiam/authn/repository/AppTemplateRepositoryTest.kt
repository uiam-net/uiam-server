package net.uiam.authn.repository

import org.jooq.DSLContext
import org.jooq.Record
import org.jooq.impl.DSL
import org.jooq.tools.jdbc.MockConnection
import org.jooq.tools.jdbc.MockDataProvider
import org.jooq.tools.jdbc.MockExecuteContext
import org.jooq.tools.jdbc.MockResult
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import net.uiam.authn.domain.entity.AppTemplateEntity
import net.uiam.db.tables.UiamAppTemplates

/**
 * [AppTemplateRepository] unit tests.
 *
 * Uses jOOQ's in-memory [MockDataProvider]（same harness as [ApplicationRepositoryTest]）:
 * zero external dependencies, runs without Docker. Exercises the real rendered SQL +
 * the `Record` -> [AppTemplateEntity] mapping.
 *
 * DB coverage gap: this does NOT execute against a live MySQL/PG instance, so
 * dialect-specific semantics are not verified here.
 */
class AppTemplateRepositoryTest {

    private val table = UiamAppTemplates.UIAM_APP_TEMPLATES

    /**
     * Captures the last executed SQL/binds and serves canned SELECT rows.
     *  - SELECT -> rows pre-loaded via [loadSelectRows] (empty by default)
     *  - anything else -> 1 affected row
     */
    private class CapturingProvider(
        val table: UiamAppTemplates,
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
            return if (sqlLower.startsWith("select")) {
                val result = DSL.using(SQLDialect_MYSQL).newResult(*table.fields())
                selectRows.forEach { result.add(it) }
                arrayOf(MockResult(selectRows.size, result))
            } else {
                arrayOf(MockResult(updateRows, null))
            }
        }
    }

    private fun newRepo(provider: CapturingProvider): Pair<AppTemplateRepository, DSLContext> {
        val dsl = DSL.using(MockConnection(provider), SQLDialect_MYSQL)
        return AppTemplateRepository(dsl) to dsl
    }

    /** Build a minimal template record matching the columns [mapTemplate] reads. */
    private fun recordFrom(dsl: DSLContext, e: AppTemplateEntity): Record {
        val rec = dsl.newRecord(table)
        rec.set(table.CODE, e.code)
        rec.set(table.NAME, e.name)
        rec.set(table.CATEGORY, e.category)
        rec.set(table.PROTOCOL, e.protocol)
        rec.set(table.ICON_URL, e.iconUrl)
        rec.set(table.DOCS_URL, e.docsUrl)
        rec.set(table.CONFIG_SCHEMA, e.configSchema)
        rec.set(table.DEFAULT_PATHS, e.defaultPaths)
        rec.set(table.SORT_ORDER, e.sortOrder)
        rec.set(table.ENABLED, e.enabled)
        rec.set(table.CREATED_AT, java.time.LocalDateTime.now())
        rec.set(table.UPDATED_AT, java.time.LocalDateTime.now())
        return rec
    }

    private fun sampleTemplate(
        code: String = "oidc-generic",
        protocol: String = "OIDC",
        enabled: Boolean = true,
    ): AppTemplateEntity = AppTemplateEntity(
        code = code,
        name = "Generic OIDC App",
        category = "standard",
        protocol = protocol,
        iconUrl = "https://cdn.example.com/oidc.svg",
        docsUrl = "https://docs.example.com/oidc",
        configSchema = "{\"fields\":[{\"key\":\"redirectUri\"}]}",
        defaultPaths = "[\"/callback\"]",
        sortOrder = 10,
        enabled = enabled,
    )

    // ----------------------------------------------------------------------
    // findAll — 列表目录入口（模板目录全局共享，无租户列；全量含停用占位）
    // ----------------------------------------------------------------------

    @Test
    fun `findAll queries uiam_app_templates without enabled filter`() {
        val provider = CapturingProvider(table)
        val (repo, dsl) = newRepo(provider)
        provider.loadSelectRows(listOf(recordFrom(dsl, sampleTemplate())))

        val result = repo.findAll()

        val sql = provider.lastSql!!
        assertTrue(sql.contains("uiam_app_templates"), "expected uiam_app_templates; sql=$sql")
        assertTrue(sql.contains("order by"), "expected stable ordering; sql=$sql")
        assertTrue(!provider.lastBinds.contains(true), "全量目录不得携带 enabled 谓词; binds=${provider.lastBinds}")
        assertEquals(1, result.size)
    }

    @Test
    fun `findAll maps every column onto the entity`() {
        val provider = CapturingProvider(table)
        val (repo, dsl) = newRepo(provider)
        provider.loadSelectRows(listOf(recordFrom(dsl, sampleTemplate(code = "header-gateway", protocol = "HEADER"))))

        val result = repo.findAll()

        assertEquals(1, result.size)
        val tpl = result[0]
        assertEquals("header-gateway", tpl.code)
        assertEquals("Generic OIDC App", tpl.name)
        assertEquals("standard", tpl.category)
        assertEquals("HEADER", tpl.protocol)
        assertEquals("https://cdn.example.com/oidc.svg", tpl.iconUrl)
        assertEquals("https://docs.example.com/oidc", tpl.docsUrl)
        assertEquals("{\"fields\":[{\"key\":\"redirectUri\"}]}", tpl.configSchema)
        assertEquals("[\"/callback\"]", tpl.defaultPaths)
        assertEquals(10, tpl.sortOrder)
        assertEquals(true, tpl.enabled)
        assertNotNull(tpl.createdAt)
        assertNotNull(tpl.updatedAt)
    }

    // ----------------------------------------------------------------------
    // findByCode — instantiate 的模板解析入口
    // ----------------------------------------------------------------------

    @Test
    fun `findByCode filters by code and maps the row`() {
        val provider = CapturingProvider(table)
        val (repo, dsl) = newRepo(provider)
        provider.loadSelectRows(listOf(recordFrom(dsl, sampleTemplate(code = "saml-enterprise", protocol = "SAML"))))

        val tpl = repo.findByCode("saml-enterprise")

        val sql = provider.lastSql!!
        assertTrue(sql.contains("uiam_app_templates"), "expected uiam_app_templates; sql=$sql")
        assertTrue(sql.contains("code ="), "expected code predicate; sql=$sql")
        assertTrue(provider.lastBinds.contains("saml-enterprise"), "code must be bound; binds=${provider.lastBinds}")

        assertNotNull(tpl)
        assertEquals("saml-enterprise", tpl!!.code)
        assertEquals("SAML", tpl.protocol)
    }

    @Test
    fun `findByCode returns null when no row matches`() {
        val provider = CapturingProvider(table)
        val (repo, _) = newRepo(provider)
        provider.loadSelectRows(emptyList())

        val tpl = repo.findByCode("nope")

        assertNull(tpl)
    }

    private companion object {
        @JvmField val SQLDialect_MYSQL: org.jooq.SQLDialect = org.jooq.SQLDialect.MYSQL
    }
}
