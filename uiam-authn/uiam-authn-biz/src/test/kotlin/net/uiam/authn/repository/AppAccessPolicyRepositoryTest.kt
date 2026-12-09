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
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import net.uiam.authn.domain.entity.AppAccessPolicyEntity
import net.uiam.authn.domain.enums.AppPolicyEffect
import net.uiam.authn.domain.enums.AppPolicySubjectType
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import net.uiam.db.tables.AuthnAppAccessPolicies
import java.time.Instant
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset

/**
 * AppAccessPolicyRepository unit tests.
 *
 * ## Test infrastructure discovered
 * The project currently has **no** Repository integration-test harness: no Testcontainers,
 * no H2, no `Abstract*RepositoryTestBase`, and the only `@SpringBootTest`
 * (`S2SAuthenticationIntegrationTest`) is `@Disabled` and needs a live DB + Redis. Rather
 * than invent an inconsistent base class, these tests drive the repository through a real
 * [DSLContext] backed by jOOQ's in-memory [MockDataProvider] — zero new dependencies, runs
 * anywhere without Docker.
 *
 * This exercises the real code paths: rendered SQL (including the `buildSpaceCondition`
 * `IS NULL` / `IN` / `OR` combinatorics), the `Record` -> [AppAccessPolicyEntity] mapping,
 * and the soft-delete `UPDATE` shape.
 *
 * **DB coverage gap:** this does NOT execute against a live MySQL/PostgreSQL instance, so
 * dialect-specific SQL semantics are not verified here. See `task-3-report.md`.
 */
class AppAccessPolicyRepositoryTest {

    private val table = AuthnAppAccessPolicies.AUTHN_APP_ACCESS_POLICIES

    /**
     * Captures the last executed SQL/binds and serves canned results:
     *  - SELECT  -> rows that were pre-loaded via [loadSelectRows] (empty by default)
     *  - INSERT  -> 1 affected row
     *  - UPDATE  -> configurable affected-row count ([updateRows], default 1)
     */
    private class CapturingProvider(
        val table: AuthnAppAccessPolicies,
        var updateRows: Int = 1,
    ) : MockDataProvider {
        /** Last executed SQL, lower-cased with backtick quoting removed (portable to assert). */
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
            // SELECT: return the pre-loaded rows. INSERT/UPDATE: pass a null result so
            // jOOQ reports the affected-row count from MockResult.rows (a non-null empty
            // Result would otherwise force jOOQ to report its size, i.e. 0).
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

    private fun newRepo(provider: CapturingProvider): Pair<AppAccessPolicyRepository, DSLContext> {
        val dsl = DSL.using(MockConnection(provider), SQLDialect_MYSQL)
        return AppAccessPolicyRepository(dsl, snowflake) to dsl
    }

    private fun recordFrom(dsl: DSLContext, e: AppAccessPolicyEntity): Record {
        val rec = dsl.newRecord(table)
        rec.set(table.ID, e.id)
        rec.set(table.UUID, e.uuid)
        rec.set(table.TENANT_ID, e.tenantId)
        rec.set(table.APP_ID, e.appId)
        rec.set(table.SPACE_ID, e.spaceId)
        rec.set(table.SUBJECT_TYPE, e.subjectType?.name)
        rec.set(table.SUBJECT_ID, e.subjectId)
        rec.set(table.EFFECT, e.effect.name)
        rec.set(table.SOURCE_TYPE, e.sourceType)
        rec.set(table.EXPIRES_AT, e.expiresAt?.atZoneSameInstant(ZoneOffset.UTC)?.toLocalDateTime())
        rec.set(table.CREATED_BY, e.createdBy)
        rec.set(table.UPDATED_BY, e.updatedBy)
        rec.set(table.DELETED_BY, e.deletedBy)
        val now = LocalDateTime.now()
        rec.set(table.CREATED_AT, e.createdAt?.atZoneSameInstant(ZoneOffset.UTC)?.toLocalDateTime() ?: now)
        rec.set(table.UPDATED_AT, e.updatedAt?.atZoneSameInstant(ZoneOffset.UTC)?.toLocalDateTime() ?: now)
        rec.set(table.DELETED_AT, e.deletedAt?.atZoneSameInstant(ZoneOffset.UTC)?.toLocalDateTime())
        return rec
    }

    private fun sampleEntity(
        id: Long = 1L,
        tenantId: Long = 10L,
        appId: Long = 100L,
        spaceId: Long? = null,
        subjectType: AppPolicySubjectType = AppPolicySubjectType.MEMBERSHIP,
        subjectId: Long = 1L,
        effect: AppPolicyEffect = AppPolicyEffect.ALLOW,
        sourceType: String = "DIRECT",
    ) = AppAccessPolicyEntity(
        id = id, uuid = "01900000-0000-7000-8000-00000000000$id", tenantId = tenantId,
        appId = appId, spaceId = spaceId, subjectType = subjectType, subjectId = subjectId,
        effect = effect, sourceType = sourceType, expiresAt = null,
    )

    // ----------------------------------------------------------------------
    // findByTenantAndSpace — SQL shape + mapping
    // ----------------------------------------------------------------------

    @Test
    fun `findByTenantAndSpace with empty spaceIds returns empty list without querying`() {
        val (repo, _) = newRepo(CapturingProvider(table))
        val result = repo.findByTenantAndSpace(10L, emptyList())
        assertTrue(result.isEmpty())
    }

    @Test
    fun `findByTenantAndSpace builds IS NULL OR IN SQL when spaceIds is mixed null and concrete`() {
        val provider = CapturingProvider(table)
        val (repo, dsl) = newRepo(provider)
        provider.loadSelectRows(listOf(recordFrom(dsl, sampleEntity(id = 1, spaceId = null))))

        val result = repo.findByTenantAndSpace(10L, listOf(50L, null))

        val sql = provider.lastSql!!
        assertTrue(sql.contains("space_id is null"), "expected IS NULL branch; sql=$sql")
        assertTrue(sql.contains("space_id in"), "expected IN branch; sql=$sql")
        assertTrue(sql.contains(" or "), "expected OR combinator; sql=$sql")
        assertTrue(sql.contains("tenant_id ="), "expected tenant filter; sql=$sql")
        assertTrue(sql.contains("deleted_at is null"), "expected soft-delete filter; sql=$sql")
        assertEquals(1, result.size)
        assertEquals(1L, result[0].id)
    }

    @Test
    fun `findByTenantAndSpace builds only IS NULL when spaceIds is all-null`() {
        val provider = CapturingProvider(table)
        val (repo, dsl) = newRepo(provider)
        provider.loadSelectRows(listOf(recordFrom(dsl, sampleEntity(id = 7, spaceId = null))))

        val result = repo.findByTenantAndSpace(10L, listOf(null))

        val sql = provider.lastSql!!
        assertTrue(sql.contains("space_id is null"), "expected IS NULL; sql=$sql")
        assertFalse(sql.contains("space_id in"), "should NOT emit IN for all-null; sql=$sql")
        assertEquals(1, result.size)
        assertEquals(7L, result[0].id)
        // Mapping fidelity:
        assertEquals(10L, result[0].tenantId)
        assertEquals(AppPolicySubjectType.MEMBERSHIP, result[0].subjectType)
        assertEquals(AppPolicyEffect.ALLOW, result[0].effect)
    }

    @Test
    fun `findByTenantAndSpace builds only IN when spaceIds is all-concrete`() {
        val provider = CapturingProvider(table)
        val (repo, dsl) = newRepo(provider)
        provider.loadSelectRows(listOf(recordFrom(dsl, sampleEntity(id = 3, spaceId = 50L))))

        val result = repo.findByTenantAndSpace(10L, listOf(50L, 51L))

        val sql = provider.lastSql!!
        assertTrue(sql.contains("space_id in"), "expected IN; sql=$sql")
        assertFalse(sql.contains("space_id is null"), "should NOT emit IS NULL for all-concrete; sql=$sql")
        assertEquals(1, result.size)
        assertEquals(50L, result[0].spaceId)
    }

    @Test
    fun `findByTenantAndSpace maps all entity fields from the record`() {
        val provider = CapturingProvider(table)
        val (repo, dsl) = newRepo(provider)
        val source = sampleEntity(
            id = 42, tenantId = 99, appId = 7, spaceId = 5,
            subjectType = AppPolicySubjectType.ORG, subjectId = 2,
            effect = AppPolicyEffect.DENY, sourceType = "INHERITED"
        )
        provider.loadSelectRows(listOf(recordFrom(dsl, source)))

        val result = repo.findByTenantAndSpace(99L, listOf(5L))

        assertEquals(1, result.size)
        val e = result[0]
        assertEquals(42L, e.id)
        assertEquals(99L, e.tenantId)
        assertEquals(7L, e.appId)
        assertEquals(5L, e.spaceId)
        assertEquals(AppPolicySubjectType.ORG, e.subjectType)
        assertEquals(2L, e.subjectId)
        assertEquals(AppPolicyEffect.DENY, e.effect)
        assertEquals("INHERITED", e.sourceType)
        assertNotNull(e.uuid)
    }

    // ----------------------------------------------------------------------
    // insert
    // ----------------------------------------------------------------------

    @Test
    fun `insert backfills id, uuid, timestamps and emits INSERT`() {
        val provider = CapturingProvider(table)
        val (repo, _) = newRepo(provider)

        val e = AppAccessPolicyEntity(
            tenantId = 10L, appId = 100L, spaceId = null,
            subjectType = AppPolicySubjectType.ROLE, subjectId = 5L,
        )
        val rows = repo.insert(e)

        assertEquals(1, rows)
        assertNotNull(e.id, "insert should backfill snowflake id")
        assertTrue(!e.uuid.isNullOrBlank(), "insert should backfill uuid")
        assertNotNull(e.createdAt)
        assertNotNull(e.updatedAt)
        val sql = provider.lastSql!!
        assertTrue(sql.startsWith("insert into"), "expected INSERT; sql=$sql")
        assertTrue(sql.contains("authn_app_access_policies"))
    }

    // ----------------------------------------------------------------------
    // softDelete
    // ----------------------------------------------------------------------

    @Test
    fun `softDelete emits UPDATE setting only deleted_at and deleted_by, never hard-delete`() {
        val provider = CapturingProvider(table, updateRows = 1)
        val (repo, _) = newRepo(provider)

        val updated = repo.softDelete(123L, 99L)

        assertEquals(1, updated)
        val sql = provider.lastSql!!
        assertTrue(sql.startsWith("update"), "expected UPDATE; sql=$sql")
        assertTrue(sql.contains("authn_app_access_policies"))
        assertTrue(sql.contains("deleted_at"), "must set deleted_at; sql=$sql")
        assertTrue(sql.contains("deleted_by"), "must set deleted_by; sql=$sql")
        assertFalse(sql.contains("delete from"), "softDelete must not hard-delete; sql=$sql")
        assertTrue(sql.contains("deleted_at is null"), "expected idempotency guard; sql=$sql")
        assertTrue(sql.contains("id ="), "expected id filter; sql=$sql")
    }

    @Test
    fun `softDelete returns affected row count`() {
        // e.g. row already deleted -> UPDATE ... WHERE deleted_at IS NULL touches 0 rows.
        val provider = CapturingProvider(table, updateRows = 0)
        val (repo, _) = newRepo(provider)
        assertEquals(0, repo.softDelete(1L, null))
    }

    private companion object {
        // Force a concrete dialect so jOOQ renders portable SQL (no live DB needed).
        @JvmField val SQLDialect_MYSQL: org.jooq.SQLDialect = org.jooq.SQLDialect.MYSQL
    }
}
