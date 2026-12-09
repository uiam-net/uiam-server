package net.uiam.protocol.oidc.config

import org.jooq.DSLContext
import org.jooq.SQLDialect
import org.jooq.impl.DSL
import org.jooq.tools.jdbc.MockConnection
import org.jooq.tools.jdbc.MockDataProvider
import org.jooq.tools.jdbc.MockExecuteContext
import org.jooq.tools.jdbc.MockResult
import org.junit.jupiter.api.Assertions.assertDoesNotThrow
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import net.uiam.db.tables.IdentityAgentIdentities
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * Agent 生命周期 + AIC 状态签发联动（P5 + 2A）：
 * - 普通 M2M（无登记行）放行；
 * - lifecycle_status != ACTIVE（SUSPENDED / RETIRED / ORPHANED）一律 fail-closed；
 * - 有 AIC 时 aic_status 非 REGISTERED fail-closed；
 * - 无 AIC 且 ACTIVE（aic=null, aic_status=PENDING）放行，使未申请 AIC 的企业数字员工可正常换票。
 */
class JwtTokenCustomizerAicStatusTest {

    private class AgentRowProvider(
        private val exists: Boolean,
        private val aic: String?,
        private val aicStatus: String?,
        private val lifecycleStatus: String?
    ) : MockDataProvider {
        override fun execute(ctx: MockExecuteContext): Array<MockResult> {
            val t = IdentityAgentIdentities.IDENTITY_AGENT_IDENTITIES
            val result = DSL.using(SQLDialect.MYSQL)
                .newResult(t.AIC, t.AIC_STATUS, t.LIFECYCLE_STATUS)
            if (exists) {
                result.add(
                    DSL.using(SQLDialect.MYSQL)
                        .newRecord(t.AIC, t.AIC_STATUS, t.LIFECYCLE_STATUS)
                        .apply {
                            set(t.AIC, aic)
                            set(t.AIC_STATUS, aicStatus)
                            set(t.LIFECYCLE_STATUS, lifecycleStatus)
                        }
                )
            }
            return arrayOf(MockResult(if (exists) 1 else 0, result))
        }
    }

    private fun dslWith(
        status: String?,
        aic: String? = "AIC-TEST-001",
        lifecycle: String? = "ACTIVE",
        exists: Boolean = status != null || lifecycle != "ACTIVE"
    ): DSLContext =
        DSL.using(MockConnection(AgentRowProvider(exists, aic, status, lifecycle)), SQLDialect.MYSQL)

    @Test
    fun `no aic row means plain m2m app passes`() {
        assertDoesNotThrow { JwtTokenCustomizerConfig(dslWith(status = null, exists = false)).assertAicRegistered(100L) }
    }

    @Test
    fun `registered aic passes`() {
        assertDoesNotThrow { JwtTokenCustomizerConfig(dslWith("REGISTERED")).assertAicRegistered(100L) }
    }

    @Test
    fun `active agent without aic and pending status passes`() {
        // 2A：外部平台（如 lexcorp-copilot）登记数字员工不带 AIC 时默认 aic_status=PENDING，
        // 只要 lifecycle=ACTIVE 必须允许签发 principal_type=agent 令牌。
        assertDoesNotThrow {
            JwtTokenCustomizerConfig(dslWith(status = "PENDING", aic = null, lifecycle = "ACTIVE", exists = true))
                .assertAicRegistered(100L)
        }
    }

    @Test
    fun `agent with explicit aic still pending fails closed`() {
        val ex = assertThrows(ProblemException::class.java) {
            JwtTokenCustomizerConfig(dslWith(status = "PENDING", aic = "AIC-TEST-001", lifecycle = "ACTIVE", exists = true))
                .assertAicRegistered(100L)
        }
        assertEquals("agent_aic_status_invalid", ex.code)
    }

    @Test
    fun `orphaned or suspended or retired lifecycle fails closed even without aic`() {
        for (lifecycle in listOf("ORPHANED", "SUSPENDED", "RETIRED")) {
            val ex = assertThrows(ProblemException::class.java) {
                JwtTokenCustomizerConfig(dslWith(status = "PENDING", aic = null, lifecycle = lifecycle, exists = true))
                    .assertAicRegistered(100L)
            }
            assertEquals("agent_lifecycle_invalid", ex.code)
        }
    }

    @Test
    fun `suspended aic fails closed with agent_aic_status_invalid`() {
        val ex = assertThrows(ProblemException::class.java) {
            JwtTokenCustomizerConfig(dslWith("SUSPENDED")).assertAicRegistered(100L)
        }
        assertEquals("agent_aic_status_invalid", ex.code)
    }

    @Test
    fun `revoked aic fails closed with agent_aic_status_invalid`() {
        val ex = assertThrows(ProblemException::class.java) {
            JwtTokenCustomizerConfig(dslWith("REVOKED")).assertAicRegistered(100L)
        }
        assertEquals("agent_aic_status_invalid", ex.code)
    }
}
