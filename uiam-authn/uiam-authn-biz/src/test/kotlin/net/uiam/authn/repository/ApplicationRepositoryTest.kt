package net.uiam.authn.repository

import org.jooq.DSLContext
import org.jooq.Record
import org.jooq.impl.DSL
import org.jooq.tools.jdbc.MockConnection
import org.jooq.tools.jdbc.MockDataProvider
import org.jooq.tools.jdbc.MockExecuteContext
import org.jooq.tools.jdbc.MockResult
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import net.uiam.authn.domain.entity.ApplicationEntity
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import net.uiam.db.tables.AuthnApplications
import java.time.Instant
import java.time.LocalDateTime

/**
 * [ApplicationRepository] unit tests.
 *
 * Uses jOOQ's in-memory [MockDataProvider] (same harness as [AppAccessPolicyRepositoryTest]):
 * zero external dependencies, runs without Docker. Exercises the real rendered SQL + the
 * `Record` -> [ApplicationEntity] mapping.
 *
 * DB coverage gap: this does NOT execute against a live MySQL instance, so dialect-specific
 * semantics are not verified here.
 */
class ApplicationRepositoryTest {

    private val table = AuthnApplications.AUTHN_APPLICATIONS

    /**
     * Captures the last executed SQL/binds and serves canned SELECT rows.
     *  - SELECT -> rows pre-loaded via [loadSelectRows] (empty by default)
     *  - anything else -> 1 affected row
     */
    private class CapturingProvider(
        val table: AuthnApplications,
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

    private val snowflake = SnowflakeIdGenerator(
        workerId = 1, epoch = Instant.parse("2026-01-01T00:00:00Z")
    )

    private fun newRepo(provider: CapturingProvider): Pair<ApplicationRepository, DSLContext> {
        val dsl = DSL.using(MockConnection(provider), SQLDialect_MYSQL)
        return ApplicationRepository(dsl, snowflake) to dsl
    }

    /** Build a minimal app record matching the columns [mapApp] reads. */
    private fun recordFrom(dsl: DSLContext, e: ApplicationEntity): Record {
        val rec = dsl.newRecord(table)
        rec.set(table.ID, e.id)
        rec.set(table.UUID, e.uuid)
        rec.set(table.TENANT_ID, e.tenantId)
        rec.set(table.CLIENT_ID, e.clientId)
        rec.set(table.CLIENT_NAME, e.clientName ?: e.name)
        rec.set(table.NAME, e.name)
        rec.set(table.TYPE, e.type)
        rec.set(table.STATUS, e.status.toShort())
        rec.set(table.IS_THIRD_PARTY, e.isThirdParty)
        rec.set(table.IS_S2S_ENABLED, e.isS2sEnabled)
        rec.set(table.ACCESS_TOKEN_VALIDITY, e.accessTokenValidity)
        rec.set(table.REFRESH_TOKEN_VALIDITY, e.refreshTokenValidity)
        rec.set(table.CREATED_AT, LocalDateTime.now())
        rec.set(table.UPDATED_AT, LocalDateTime.now())
        rec.set(table.DELETED_AT, null)
        return rec
    }

    private fun sampleApp(id: Long, tenantId: Long, name: String = "app-$id"): ApplicationEntity {
        return ApplicationEntity(
            id = id,
            uuid = "uuid-$id",
            tenantId = tenantId,
            clientId = "client-$id",
            name = name,
            clientName = name,
            type = "SPA",
            status = 1,
        )
    }

    // ----------------------------------------------------------------------
    // findAppsByIds — tenant scoping (the hardening under review)
    // ----------------------------------------------------------------------

    @Test
    fun `findAppsByIds returns empty list without querying when ids is empty`() {
        val provider = CapturingProvider(table)
        val (repo, _) = newRepo(provider)
        val result = repo.findAppsByIds(tenantId = 10L, ids = emptyList())
        assertTrue(result.isEmpty())
        assertTrue(provider.lastSql == null, "must not execute any SQL for empty ids")
    }

    @Test
    fun `findAppsByIds filters by tenant_id AND id IN AND deleted_at IS NULL`() {
        val provider = CapturingProvider(table)
        val (repo, dsl) = newRepo(provider)
        // Only one row is returned by the mock; what matters here is the SQL shape + binds.
        provider.loadSelectRows(listOf(recordFrom(dsl, sampleApp(id = 1, tenantId = 10L))))

        val result = repo.findAppsByIds(tenantId = 10L, ids = listOf(1L, 2L))

        val sql = provider.lastSql!!
        assertTrue(sql.contains("select"), "expected SELECT; sql=$sql")
        assertTrue(sql.contains("tenant_id ="), "expected tenant_id filter; sql=$sql")
        assertTrue(sql.contains("id in"), "expected id IN filter; sql=$sql")
        assertTrue(sql.contains("deleted_at is null"), "expected soft-delete filter; sql=$sql")
        // Mapping fidelity on the single returned row:
        assertEquals(1, result.size)
        assertEquals(1L, result[0].id)
        assertEquals(10L, result[0].tenantId)
    }

    @Test
    fun `findAppsByIds binds the tenantId into the query (defense-in-depth, not just the caller)`() {
        val provider = CapturingProvider(table)
        val (repo, _) = newRepo(provider)

        repo.findAppsByIds(tenantId = 99L, ids = listOf(7L))

        // The tenant id must be a bind value pushed down to the DB, so cross-tenant ids are
        // filtered at the data layer — not merely trusted to be correct at the call site.
        assertTrue(provider.lastBinds.contains(99L), "tenantId must be bound; binds=${provider.lastBinds}")
        assertTrue(provider.lastBinds.contains(7L), "id must be bound; binds=${provider.lastBinds}")
    }

    @Test
    fun `findAppsByIds excludes rows whose tenant_id differs even if their id was requested`() {
        val provider = CapturingProvider(table)
        val (repo, dsl) = newRepo(provider)
        // Caller passes ids {1, 2}; mock simulates the DB returning a row for id=2 only
        // (id=1 is cross-tenant and would be filtered out by the tenant_id predicate at the DB).
        provider.loadSelectRows(listOf(recordFrom(dsl, sampleApp(id = 2, tenantId = 10L))))

        val result = repo.findAppsByIds(tenantId = 10L, ids = listOf(1L, 2L))

        // The query emits the tenant_id predicate, so any cross-tenant id (e.g. id=1 belonging
        // to another tenant) cannot leak through. Assert the predicate is present and that the
        // returned row belongs to the queried tenant.
        val sql = provider.lastSql!!
        assertTrue(sql.contains("tenant_id ="), "tenant_id predicate must be present; sql=$sql")
        assertFalse(
            result.any { it.tenantId != 10L },
            "no returned entity may belong to a different tenant; got tenants=${result.map { it.tenantId }}"
        )
        assertEquals(1, result.size)
        assertEquals(2L, result[0].id)
    }

    // ----------------------------------------------------------------------
    // findAppByName — provision 幂等键查重（评审 fix 5：必须带软删过滤）
    // ----------------------------------------------------------------------

    @Test
    fun `findAppByName filters by tenant and name with soft-delete predicate`() {
        val provider = CapturingProvider(table)
        val (repo, dsl) = newRepo(provider)
        provider.loadSelectRows(listOf(recordFrom(dsl, sampleApp(id = 1, tenantId = 10L, name = "某某企业员工端"))))

        val app = repo.findAppByName(10L, "某某企业员工端")

        val sql = provider.lastSql!!
        assertTrue(sql.contains("tenant_id ="), "expected tenant filter; sql=$sql")
        assertTrue(sql.contains("name ="), "expected name filter; sql=$sql")
        assertTrue(sql.contains("deleted_at is null"), "expected soft-delete filter; sql=$sql")
        assertEquals(1, app?.id)
        assertEquals(10L, app?.tenantId)
    }

    // ----------------------------------------------------------------------
    // 托管登录上下文列（default_space_code / qr_confirm_deep_link，human-oidc-login Task 2）
    // ----------------------------------------------------------------------

    @Test
    fun `mapApp reads default_space_code and qr_confirm_deep_link columns`() {
        val provider = CapturingProvider(table)
        val (repo, dsl) = newRepo(provider)
        val rec = recordFrom(dsl, sampleApp(id = 1, tenantId = 10L))
        rec.set(table.DEFAULT_SPACE_CODE, "workspace-main")
        rec.set(table.QR_CONFIRM_DEEP_LINK, "myapp://qr-confirm?token={qrToken}")
        provider.loadSelectRows(listOf(rec))

        val app = repo.findAppByUuidOrId("uuid-1")

        assertTrue(app != null, "row must be returned")
        assertEquals("workspace-main", app!!.defaultSpaceCode, "default_space_code 映射到实体")
        assertEquals("myapp://qr-confirm?token={qrToken}", app.qrConfirmDeepLink, "qr_confirm_deep_link 映射到实体")
    }

    @Test
    fun `updateApp renders and binds the login context columns`() {
        val provider = CapturingProvider(table)
        val (repo, _) = newRepo(provider)

        repo.updateApp(
            sampleApp(id = 1, tenantId = 10L).copy(
                defaultSpaceCode = "workspace-main",
                qrConfirmDeepLink = "myapp://qr-confirm?token={qrToken}"
            )
        )

        val sql = provider.lastSql!!
        assertTrue(sql.contains("default_space_code"), "update 语句必须包含 default_space_code; sql=$sql")
        assertTrue(sql.contains("qr_confirm_deep_link"), "update 语句必须包含 qr_confirm_deep_link; sql=$sql")
        assertTrue(provider.lastBinds.contains("workspace-main"), "值必须绑定; binds=${provider.lastBinds}")
        assertTrue(
            provider.lastBinds.contains("myapp://qr-confirm?token={qrToken}"),
            "值必须绑定; binds=${provider.lastBinds}"
        )
    }

    // ----------------------------------------------------------------------
    // 应用协议与模板列（protocol / template_code，app-protocol-adapter Task 3 addendum）
    // ----------------------------------------------------------------------

    @Test
    fun `mapApp reads protocol and template_code columns`() {
        val provider = CapturingProvider(table)
        val (repo, dsl) = newRepo(provider)
        val rec = recordFrom(dsl, sampleApp(id = 1, tenantId = 10L))
        rec.set(table.PROTOCOL, "HEADER")
        rec.set(table.TEMPLATE_CODE, "header-gateway")
        provider.loadSelectRows(listOf(rec))

        val app = repo.findAppByUuidOrId("uuid-1")

        assertTrue(app != null, "row must be returned")
        assertEquals("HEADER", app!!.protocol, "protocol 映射到实体")
        assertEquals("header-gateway", app.templateCode, "template_code 映射到实体")
    }

    @Test
    fun `insertApp renders and binds protocol and template_code`() {
        val provider = CapturingProvider(table)
        val (repo, _) = newRepo(provider)

        repo.insertApp(
            sampleApp(id = 1, tenantId = 10L).copy(protocol = "HEADER", templateCode = "header-gateway")
        )

        val sql = provider.lastSql!!
        assertTrue(sql.contains("protocol"), "insert 语句必须包含 protocol; sql=$sql")
        assertTrue(sql.contains("template_code"), "insert 语句必须包含 template_code; sql=$sql")
        assertTrue(provider.lastBinds.contains("HEADER"), "protocol 值必须绑定; binds=${provider.lastBinds}")
        assertTrue(
            provider.lastBinds.contains("header-gateway"),
            "template_code 值必须绑定; binds=${provider.lastBinds}"
        )
    }

    @Test
    fun `updateApp renders and binds protocol and template_code`() {
        val provider = CapturingProvider(table)
        val (repo, _) = newRepo(provider)

        repo.updateApp(
            sampleApp(id = 1, tenantId = 10L).copy(protocol = "LINK", templateCode = "link-workbench")
        )

        val sql = provider.lastSql!!
        assertTrue(sql.contains("protocol"), "update 语句必须包含 protocol; sql=$sql")
        assertTrue(sql.contains("template_code"), "update 语句必须包含 template_code; sql=$sql")
        assertTrue(provider.lastBinds.contains("LINK"), "protocol 值必须绑定; binds=${provider.lastBinds}")
        assertTrue(
            provider.lastBinds.contains("link-workbench"),
            "template_code 值必须绑定; binds=${provider.lastBinds}"
        )
    }

    @Test
    fun `mapApp reads is_cross_tenant column`() {
        val provider = CapturingProvider(table)
        val (repo, dsl) = newRepo(provider)
        val rec = recordFrom(dsl, sampleApp(id = 1, tenantId = 10L))
        rec.set(table.IS_CROSS_TENANT, true)
        provider.loadSelectRows(listOf(rec))

        val app = repo.findAppByUuidOrId("uuid-1")

        assertTrue(app != null, "row must be returned")
        assertEquals(true, app!!.isCrossTenant, "is_cross_tenant 映射到实体")
    }

    @Test
    fun `insertApp and updateApp render and bind is_cross_tenant`() {
        val provider = CapturingProvider(table)
        val (repo, _) = newRepo(provider)

        repo.insertApp(sampleApp(id = 1, tenantId = 10L).copy(isCrossTenant = true))
        val insertSql = provider.lastSql!!
        assertTrue(insertSql.contains("is_cross_tenant"), "insert 语句必须包含 is_cross_tenant; sql=$insertSql")
        assertTrue(provider.lastBinds.contains(true), "insert is_cross_tenant 值必须绑定; binds=${provider.lastBinds}")

        repo.updateApp(sampleApp(id = 1, tenantId = 10L).copy(isCrossTenant = true))
        val updateSql = provider.lastSql!!
        assertTrue(updateSql.contains("is_cross_tenant"), "update 语句必须包含 is_cross_tenant; sql=$updateSql")
        assertTrue(provider.lastBinds.contains(true), "update is_cross_tenant 值必须绑定; binds=${provider.lastBinds}")
    }

    private companion object {
        @JvmField val SQLDialect_MYSQL: org.jooq.SQLDialect = org.jooq.SQLDialect.MYSQL
    }
}
