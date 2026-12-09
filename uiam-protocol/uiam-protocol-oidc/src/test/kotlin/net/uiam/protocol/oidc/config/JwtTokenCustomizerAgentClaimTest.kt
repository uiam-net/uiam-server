package net.uiam.protocol.oidc.config

import org.jooq.DSLContext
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
import org.junit.jupiter.api.Test
import org.springframework.security.oauth2.jwt.JwtClaimsSet
import net.uiam.db.tables.AgentTemplates
import net.uiam.db.tables.IdentityAgentIdentities

/**
 * P6（spec K.1.3）：`principal_type=agent` token claim。
 *
 * 机器 token 签发时，application 在 identity_agent_identities 有登记行 →
 * 主体升级为 agent：`principal_type=agent` + `agent_id`（登记行 uuid）+ `aic`（非空时）；
 * 无登记行 = 普通 M2M，保持 P1 的 machine/client 语义，不发 agent_id。
 */
class JwtTokenCustomizerAgentClaimTest {

    /** 登记行（6 列，对齐 P1-A findAgentRegistration 查询）单值结果提供器：uuid 非空 = 有登记行。 */
    private class AgentRegistrationProvider(
        private val uuid: String?,
        private val aic: String?,
        private val spaceId: Long? = 10L,
        private val autonomyLevel: String? = "L2_BOUNDED",
        private val ttlOverride: Int? = null,
        private val templateTtl: Int? = 600
    ) : MockDataProvider {
        override fun execute(ctx: MockExecuteContext): Array<MockResult> {
            val t = IdentityAgentIdentities.IDENTITY_AGENT_IDENTITIES
            val tpl = AgentTemplates.AGENT_TEMPLATES
            val result = DSL.using(SQLDialect.MYSQL)
                .newResult(t.UUID, t.AIC, t.SPACE_ID, t.AUTONOMY_LEVEL, t.MAX_TOKEN_TTL_OVERRIDE, tpl.MAX_TOKEN_TTL_SECONDS)
            if (uuid != null) {
                result.add(
                    DSL.using(SQLDialect.MYSQL)
                        .newRecord(t.UUID, t.AIC, t.SPACE_ID, t.AUTONOMY_LEVEL, t.MAX_TOKEN_TTL_OVERRIDE, tpl.MAX_TOKEN_TTL_SECONDS)
                        .apply {
                            set(t.UUID, uuid)
                            set(t.AIC, aic)
                            set(t.SPACE_ID, spaceId)
                            set(t.AUTONOMY_LEVEL, autonomyLevel)
                            set(t.MAX_TOKEN_TTL_OVERRIDE, ttlOverride)
                            set(tpl.MAX_TOKEN_TTL_SECONDS, templateTtl)
                        }
                )
            }
            return arrayOf(MockResult(if (uuid == null) 0 else 1, result))
        }
    }

    private fun config(uuid: String?, aic: String?): JwtTokenCustomizerConfig =
        JwtTokenCustomizerConfig(DSL.using(MockConnection(AgentRegistrationProvider(uuid, aic)), SQLDialect.MYSQL))

    private fun claimsOf(agentRow: JwtTokenCustomizerConfig.AgentRegistrationRow?, isMachine: Boolean): Map<String, Any?> {
        val builder = JwtClaimsSet.builder()
        JwtTokenCustomizerConfig.applyAgentClaims(builder, agentRow, isMachine)
        return builder.build().claims
    }

    @Test
    fun `registered agent app emits principal_type agent with agent_id`() {
        val row = config("0198abcd-0000-7000-8000-000000000001", "1.2.156.112564.2.1.1.1")
            .findAgentRegistration(100L)
        assertNotNull(row)
        val claims = claimsOf(row, isMachine = true)
        assertEquals("agent", claims["principal_type"])
        assertEquals("autonomous", claims["delegation_mode"])
        assertEquals("0198abcd-0000-7000-8000-000000000001", claims["agent_id"])
        assertEquals("1.2.156.112564.2.1.1.1", claims["aic"])
        assertEquals("L2_BOUNDED", claims["autonomy_level"])
        assertEquals("10", claims["space_id"])
    }

    @Test
    fun `agent app without aic emits agent_id only`() {
        val row = config("0198abcd-0000-7000-8000-000000000002", null)
            .findAgentRegistration(100L)
        assertNotNull(row)
        val claims = claimsOf(row, isMachine = true)
        assertEquals("agent", claims["principal_type"])
        assertEquals("0198abcd-0000-7000-8000-000000000002", claims["agent_id"])
        assertFalse(claims.containsKey("aic"))
    }

    @Test
    fun `plain m2m app keeps principal_type machine`() {
        val row = config(null, null).findAgentRegistration(100L)
        assertNull(row)
        val claims = claimsOf(row, isMachine = true)
        assertEquals("machine", claims["principal_type"])
        assertFalse(claims.containsKey("agent_id"))
        assertFalse(claims.containsKey("aic"))
    }
}
