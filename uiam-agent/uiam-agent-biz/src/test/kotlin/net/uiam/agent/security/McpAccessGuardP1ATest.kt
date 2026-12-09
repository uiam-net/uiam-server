package net.uiam.agent.security

import org.jooq.SQLDialect
import org.jooq.impl.DSL
import org.jooq.tools.jdbc.MockConnection
import org.jooq.tools.jdbc.MockDataProvider
import org.jooq.tools.jdbc.MockExecuteContext
import org.jooq.tools.jdbc.MockResult
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test
import org.springframework.security.oauth2.jwt.Jwt
import net.uiam.db.tables.AgentTemplates
import net.uiam.db.tables.AuthnApplications
import net.uiam.db.tables.IdentityAgentIdentities
import java.time.Instant

class McpAccessGuardP1ATest {

    private class Provider(
        private val spaceId: Long,
        private val autonomyLevel: String,
        private val templateBoundary: String? = null,
        private val boundaryOverride: String? = null
    ) : MockDataProvider {
        override fun execute(ctx: MockExecuteContext): Array<MockResult> {
            val sql = ctx.sql().lowercase()
            return when {
                sql.contains("identity_agent_identities") -> {
                    val t = IdentityAgentIdentities.IDENTITY_AGENT_IDENTITIES
                    val tpl = AgentTemplates.AGENT_TEMPLATES
                    val result = DSL.using(SQLDialect.MYSQL)
                        .newResult(t.AIC, t.AIC_STATUS, t.LIFECYCLE_STATUS, t.SPACE_ID, t.AUTONOMY_LEVEL, t.BOUNDARY_OVERRIDE, tpl.BOUNDARY)
                    DSL.using(SQLDialect.MYSQL)
                        .newRecord(t.AIC, t.AIC_STATUS, t.LIFECYCLE_STATUS, t.SPACE_ID, t.AUTONOMY_LEVEL, t.BOUNDARY_OVERRIDE, tpl.BOUNDARY)
                        .apply {
                            set(t.AIC, null)
                            set(t.AIC_STATUS, "PENDING")
                            set(t.LIFECYCLE_STATUS, "ACTIVE")
                            set(t.SPACE_ID, spaceId)
                            set(t.AUTONOMY_LEVEL, autonomyLevel)
                            set(t.BOUNDARY_OVERRIDE, boundaryOverride)
                            set(tpl.BOUNDARY, templateBoundary)
                        }
                        .let(result::add)
                    arrayOf(MockResult(1, result))
                }
                sql.contains("authn_applications") -> {
                    val app = AuthnApplications.AUTHN_APPLICATIONS
                    val result = DSL.using(SQLDialect.MYSQL).newResult(app.ID)
                    DSL.using(SQLDialect.MYSQL).newRecord(app.ID).apply { set(app.ID, 100L) }.let(result::add)
                    arrayOf(MockResult(1, result))
                }
                else -> arrayOf(MockResult(0, null))
            }
        }
    }

    private fun jwt(spaceIdClaim: String? = null): Jwt = Jwt.withTokenValue("t")
        .header("alg", "RS256")
        .subject("sub-1")
        .issuedAt(Instant.now())
        .expiresAt(Instant.now().plusSeconds(60))
        .audience(listOf("uiam-mcp"))
        .claim("principal_type", "agent")
        .claim("client_id", "agent-1")
        .apply { spaceIdClaim?.let { claim("space_id", it) } }
        .build()

    @Test
    fun `space mismatch is denied by check`() {
        val dsl = DSL.using(MockConnection(Provider(spaceId = 10L, autonomyLevel = "L2_BOUNDED")), SQLDialect.MYSQL)
        val guard = McpAccessGuard(dsl, McpSecurityProperties())
        assertEquals("AGENT_SPACE_MISMATCH", guard.check(jwt(spaceIdClaim = "20")))
        assertNull(guard.check(jwt(spaceIdClaim = "10")))
    }

    @Test
    fun `boundary denied_actions, L0_READONLY mutating, and requires_approval_for are enforced`() {
        val dsl = DSL.using(
            MockConnection(
                Provider(
                    spaceId = 10L,
                    autonomyLevel = "L0_READONLY",
                    templateBoundary = """{"denied_actions":["delete:*"]}""",
                    boundaryOverride = """{"requires_approval_for":["export_report"]}"""
                )
            ),
            SQLDialect.MYSQL
        )
        val guard = McpAccessGuard(dsl, McpSecurityProperties())
        val token = jwt("10")
        assertEquals("BOUNDARY_ACTION_DENIED", guard.checkActionBoundary(token, "delete:customer"))
        assertEquals("AGENT_AUTONOMY_READONLY", guard.checkActionBoundary(token, "update_order"))
        assertEquals("APPROVAL_REQUIRED", guard.checkActionBoundary(token, "export_report"))
        assertNull(guard.checkActionBoundary(token, "get_order"))
    }
}
