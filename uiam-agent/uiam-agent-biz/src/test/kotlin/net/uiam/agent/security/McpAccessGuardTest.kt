package net.uiam.agent.security

import org.jooq.DSLContext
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
import net.uiam.db.tables.AuthnApplications
import net.uiam.db.tables.AgentTemplates
import net.uiam.db.tables.IdentityAgentIdentities
import java.time.Instant

/**
 * /mcp 准入守卫（spec §7 #1/#2 准入侧）：aud 必含 resource indicator；
 * 机器主体 AIC 非 REGISTERED 拒绝；人类/委托 token 只做 aud 检查。
 */
class McpAccessGuardTest {

    /** 两条 SELECT：第 1 条查 application id，第 2 条查 (7 列 Agent 准入快照)。 */
    private class TwoStepProvider(
        private val appId: Long?,
        private val aicStatus: String?,
        private val aic: String? = "AIC-TEST-001",
        private val lifecycleStatus: String? = "ACTIVE",
        private val spaceId: Long = 0L,
        private val autonomyLevel: String = "L1_SUPERVISED",
        private val boundaryOverride: String? = null,
        private val templateBoundary: String? = null
    ) : MockDataProvider {
        override fun execute(ctx: MockExecuteContext): Array<MockResult> {
            val sql = ctx.sql().lowercase()
            return when {
                sql.contains("identity_agent_identities") -> {
                    val t = IdentityAgentIdentities.IDENTITY_AGENT_IDENTITIES
                    val tpl = AgentTemplates.AGENT_TEMPLATES
                    val result = DSL.using(SQLDialect.MYSQL)
                        .newResult(t.AIC, t.AIC_STATUS, t.LIFECYCLE_STATUS, t.SPACE_ID, t.AUTONOMY_LEVEL, t.BOUNDARY_OVERRIDE, tpl.BOUNDARY)
                    if (aicStatus != null || lifecycleStatus != "ACTIVE") {
                        DSL.using(SQLDialect.MYSQL)
                            .newRecord(t.AIC, t.AIC_STATUS, t.LIFECYCLE_STATUS, t.SPACE_ID, t.AUTONOMY_LEVEL, t.BOUNDARY_OVERRIDE, tpl.BOUNDARY)
                            .apply {
                                set(t.AIC, aic)
                                set(t.AIC_STATUS, aicStatus)
                                set(t.LIFECYCLE_STATUS, lifecycleStatus)
                                set(t.SPACE_ID, spaceId)
                                set(t.AUTONOMY_LEVEL, autonomyLevel)
                                set(t.BOUNDARY_OVERRIDE, boundaryOverride)
                                set(tpl.BOUNDARY, templateBoundary)
                            }
                            .let(result::add)
                    }
                    arrayOf(MockResult(result.size, result))
                }
                sql.contains("authn_applications") -> {
                    val result = DSL.using(SQLDialect.MYSQL)
                        .newResult(AuthnApplications.AUTHN_APPLICATIONS.ID)
                    appId?.let {
                        DSL.using(SQLDialect.MYSQL)
                            .newRecord(AuthnApplications.AUTHN_APPLICATIONS.ID)
                            .apply { set(AuthnApplications.AUTHN_APPLICATIONS.ID, it) }
                            .let(result::add)
                    }
                    arrayOf(MockResult(if (appId == null) 0 else 1, result))
                }
                else -> arrayOf(MockResult(0, null))
            }
        }
    }

    private fun jwt(
        aud: List<String>?,
        principalType: String?,
        clientId: String? = "agent-client",
        extraClaims: Map<String, Any?> = emptyMap()
    ): Jwt = Jwt.withTokenValue("t")
        .header("alg", "RS256")
        .subject("sub-1")
        .issuedAt(Instant.now())
        .expiresAt(Instant.now().plusSeconds(60))
        .apply {
            aud?.let { audience(it) }
            principalType?.let { claim("principal_type", it) }
            clientId?.let { claim("client_id", it) }
            extraClaims.forEach { (key, value) -> value?.let { claim(key, it) } }
        }
        .build()

    /** 默认 McpSecurityProperties（requireAudience=true，resourceIndicator=uiam-mcp）。 */
    private fun props(): McpSecurityProperties = McpSecurityProperties()

    /** 两步 Mock 数据源：第 1 条 SELECT 返回 appId，第 2 条返回 (aic, aicStatus, lifecycleStatus)。 */
    private fun dslContextWith(
        appId: Long?,
        aicStatus: String?,
        aic: String? = "AIC-TEST-001",
        lifecycleStatus: String? = "ACTIVE"
    ): DSLContext =
        DSL.using(MockConnection(TwoStepProvider(appId, aicStatus, aic, lifecycleStatus)), SQLDialect.MYSQL)

    private fun guard(
        appId: Long? = 100L,
        aicStatus: String? = null,
        aic: String? = "AIC-TEST-001",
        lifecycleStatus: String? = "ACTIVE",
        requireAud: Boolean = true
    ) =
        McpAccessGuard(
            dslContextWith(appId, aicStatus, aic, lifecycleStatus),
            // 注意形参名用 requireAud：apply 块内同名引用会解析到 receiver 属性造成自赋值
            props().apply { this.requireAudience = requireAud }
        )

    @Test
    fun `missing aud is denied when required`() {
        val reason = guard().check(jwt(null, "machine"))
        assertEquals("AUD_MISSING", reason)
    }

    @Test
    fun `aud without indicator is denied`() {
        assertEquals("AUD_MISMATCH", guard().check(jwt(listOf("other-api"), "machine")))
    }

    @Test
    fun `machine token with registered aic passes`() {
        assertNull(guard(aicStatus = "REGISTERED").check(jwt(listOf("uiam-mcp"), "machine")))
    }

    @Test
    fun `machine token with suspended aic is denied`() {
        assertEquals("AIC_SUSPENDED", guard(aicStatus = "SUSPENDED").check(jwt(listOf("uiam-mcp"), "machine")))
    }

    @Test
    fun `delegated token with suspended aic is denied`() {
        // GW-1 缺陷回归：exchange delegation 产物（principal_type=machine + act + client_id，
        // sub=用户）此前丢 principal_type 跳过 AIC 检查，SUSPENDED Agent 经委托链击穿门禁。
        // 修复后 delegated 形态与直发 machine token 同一准入语义：AIC 状态照样被查。
        val delegated = jwt(
            aud = listOf("uiam-mcp"),
            principalType = "machine",
            clientId = "agent-client",
            extraClaims = mapOf(
                "act" to mapOf("sub" to "agent-client", "client_id" to "agent-client")
            )
        )
        assertEquals("AIC_SUSPENDED", guard(aicStatus = "SUSPENDED").check(delegated))
        assertEquals(null, guard(aicStatus = "REGISTERED").check(delegated))
    }

    @Test
    fun `human token skips aic check`() {
        assertNull(guard(appId = null, aicStatus = "SUSPENDED").check(jwt(listOf("uiam-mcp"), null)))
    }

    @Test
    fun `audience check can be disabled for migration window`() {
        assertNull(
            guard(requireAud = false, appId = null, aicStatus = null)
                .check(jwt(null, "machine"))
        )
    }

    @Test
    fun `custom indicator mismatch is denied`() {
        val guard = McpAccessGuard(dslContextWith(appId = 1L, aicStatus = "REGISTERED"), props())
        val reason = guard.check(jwt(aud = listOf("orders-mcp"), principalType = null), "uiam-mcp")
        assertEquals("AUD_MISMATCH", reason)
    }

    @Test
    fun `custom indicator match passes without AIC row`() {
        val guard = McpAccessGuard(dslContextWith(appId = null, aicStatus = null), props())
        val reason = guard.check(jwt(aud = listOf("orders-mcp"), principalType = null), "orders-mcp")
        assertNull(reason)
    }

    @Test
    fun `blank indicator falls back to default props value`() {
        val guard = McpAccessGuard(dslContextWith(appId = null, aicStatus = null), props())
        val reason = guard.check(jwt(aud = listOf("uiam-mcp"), principalType = null), " ")
        assertNull(reason)
    }

    @Test
    fun `active agent without aic and pending status passes mcp guard`() {
        assertNull(
            guard(aicStatus = "PENDING", aic = null, lifecycleStatus = "ACTIVE")
                .check(jwt(listOf("uiam-mcp"), "agent"))
        )
    }

    @Test
    fun `orphaned or suspended agent lifecycle is denied by mcp guard`() {
        assertEquals(
            "AGENT_ORPHANED",
            guard(aicStatus = "PENDING", aic = null, lifecycleStatus = "ORPHANED")
                .check(jwt(listOf("uiam-mcp"), "agent"))
        )
        assertEquals(
            "AGENT_SUSPENDED",
            guard(aicStatus = "REGISTERED", aic = "AIC-1", lifecycleStatus = "SUSPENDED")
                .check(jwt(listOf("uiam-mcp"), "agent"))
        )
    }
}
