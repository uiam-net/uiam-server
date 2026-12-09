package net.uiam.authn.service

import org.jooq.Record
import org.jooq.SQLDialect
import org.jooq.impl.DSL
import org.jooq.tools.jdbc.MockConnection
import org.jooq.tools.jdbc.MockDataProvider
import org.jooq.tools.jdbc.MockExecuteContext
import org.jooq.tools.jdbc.MockResult
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken
import org.springframework.security.core.authority.SimpleGrantedAuthority
import org.springframework.security.jackson.SecurityJacksonModules
import net.uiam.authn.domain.OidcUserPrincipal
import net.uiam.db.tables.AuthnApplications
import tools.jackson.databind.jsontype.BasicPolymorphicTypeValidator
import tools.jackson.databind.json.JsonMapper

/**
 * Task 2: `OidcUserPrincipal` & `OidcClientDirectory` unit tests.
 */
class OidcUserPrincipalAndDirectoryTest {

    @Test
    fun `OidcUserPrincipal exposes username via getUsername while preserving membershipUuid`() {
        val principal = OidcUserPrincipal(
            userId = "1001",
            membershipUuid = "0198c0de-0000-7000-8000-000000000101",
            tenantId = "10",
            tenantCode = "acme",
            spaceId = "20",
            username = "alice",
            authorities = listOf(SimpleGrantedAuthority("ROLE_USER"))
        )

        assertEquals("alice", principal.username)
        assertEquals("0198c0de-0000-7000-8000-000000000101", principal.membershipUuid)
        assertEquals("1001", principal.userId)
        assertEquals("10", principal.tenantId)
        assertEquals("acme", principal.tenantCode)
        assertEquals("20", principal.spaceId)
        assertNull(principal.password)
        assertTrue(principal.isAccountNonExpired)
        assertTrue(principal.isAccountNonLocked)
        assertTrue(principal.isCredentialsNonExpired)
        assertTrue(principal.isEnabled)
        assertEquals(listOf("ROLE_USER"), principal.authorities.map { it.authority })
    }

    @Test
    fun `OidcUserPrincipal round-trips through SAS SecurityJacksonModules mapper`() {
        val mapper = JsonMapper.builder()
            .findAndAddModules()
            .addModules(
                SecurityJacksonModules.getModules(
                    OidcUserPrincipalAndDirectoryTest::class.java.classLoader,
                    BasicPolymorphicTypeValidator.builder()
                        .allowIfSubType("java.")
                        .allowIfSubType("org.springframework.")
                        .allowIfSubType("net.uiam.")
                )
            )
            .build()

        val principal = OidcUserPrincipal(
            userId = "1001",
            membershipUuid = "0198c0de-0000-7000-8000-000000000101",
            tenantId = "10",
            tenantCode = "acme",
            spaceId = "20",
            username = "alice",
            authorities = listOf(SimpleGrantedAuthority("ROLE_USER"))
        )
        val auth = UsernamePasswordAuthenticationToken.authenticated(
            principal,
            null,
            principal.authorities
        )

        val json = mapper.writeValueAsString(auth)
        val restored = mapper.readValue(json, UsernamePasswordAuthenticationToken::class.java)
        val restoredPrincipal = restored.principal as OidcUserPrincipal

        assertEquals("alice", restoredPrincipal.username)
        assertEquals("0198c0de-0000-7000-8000-000000000101", restoredPrincipal.membershipUuid)
        assertEquals("1001", restoredPrincipal.userId)
        assertEquals("acme", restoredPrincipal.tenantCode)
    }

    @Test
    fun `OidcClientDirectory maps findByClientId and findByUuid rows`() {
        val t = AuthnApplications.AUTHN_APPLICATIONS
        val statements = mutableListOf<String>()
        val selectedFields = arrayOf<org.jooq.Field<*>>(
            t.UUID, t.NAME, t.CLIENT_ID, t.TENANT_ID, t.DEFAULT_SPACE_CODE, t.IS_CROSS_TENANT, t.TYPE
        )
        var rows: List<Record> = emptyList()
        val provider = object : MockDataProvider {
            override fun execute(ctx: MockExecuteContext): Array<MockResult> {
                statements += ctx.sql().lowercase()
                val result = DSL.using(SQLDialect.MYSQL).newResult(*selectedFields)
                rows.forEach { result.add(it) }
                return arrayOf(MockResult(rows.size, result))
            }
        }
        val dsl = DSL.using(MockConnection(provider), SQLDialect.MYSQL)
        val directory = OidcClientDirectory(dsl)

        val rec = dsl.newRecord(*selectedFields)
        rec.set(t.UUID, "app-uuid-1")
        rec.set(t.NAME, "Portal")
        rec.set(t.CLIENT_ID, "system-login-client")
        rec.set(t.TENANT_ID, 1L)
        rec.set(t.DEFAULT_SPACE_CODE, "default")
        rec.set(t.IS_CROSS_TENANT, true)
        rec.set(t.TYPE, "Web")
        rows = listOf(rec)

        val byClient = directory.findByClientId("system-login-client")
        assertNotNull(byClient)
        assertEquals("app-uuid-1", byClient!!.uuid)
        assertEquals("Portal", byClient.name)
        assertEquals("system-login-client", byClient.clientId)
        assertEquals(1L, byClient.tenantId)
        assertEquals("default", byClient.defaultSpaceCode)
        assertTrue(byClient.isCrossTenant)
        assertEquals("Web", byClient.type)

        val byUuid = directory.findByUuid("app-uuid-1")
        assertNotNull(byUuid)
        assertEquals("system-login-client", byUuid!!.clientId)
        assertFalse(statements.any { it.contains("client_secret_encrypted") || it.contains("jwk_set") })
    }
}
