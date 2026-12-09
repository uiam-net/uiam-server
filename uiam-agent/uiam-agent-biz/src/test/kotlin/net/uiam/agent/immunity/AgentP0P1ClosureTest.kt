package net.uiam.agent.immunity

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import org.mockito.Mockito.`when`
import org.springframework.context.ApplicationEventPublisher
import net.uiam.agent.domain.entity.AgentIdentityEntity
import net.uiam.agent.domain.entity.AgentTemplateEntity
import net.uiam.agent.domain.model.AgentBoundary
import net.uiam.agent.repository.AgentIdentityRepository
import net.uiam.agent.repository.AgentTemplateRepository
import net.uiam.agent.security.AgentRagGuardSpiImpl

class AgentP0P1ClosureTest {

    @Test
    fun `AgentBoundary parses budgets and merges tighter with override`() {
        val tpl = AgentBoundary.fromJson(
            """{"denied_actions":["db:drop"],"max_data_classification":"CONFIDENTIAL","budgets":{"rate_limit":{"max_requests":10,"window_seconds":60}}}"""
        )
        val ov = AgentBoundary.fromJson(
            """{"max_data_classification":"INTERNAL","budgets":{"spend_limit":{"max_amount":500}}}"""
        )
        val merged = AgentBoundary.mergeTighter(tpl, ov)
        assertEquals("INTERNAL", merged.maxDataClassification)
        assertTrue(merged.budgets.containsKey("rate_limit"))
        assertTrue(merged.budgets.containsKey("spend_limit"))
    }

    @Test
    fun `AgentAnomalyDetector downgrades on 5 denials and immediately suspends on MANDATE_ARGS_MISMATCH`() {
        val repo = Mockito.mock(AgentIdentityRepository::class.java)
        val publisher = Mockito.mock(ApplicationEventPublisher::class.java)
        val agent = AgentIdentityEntity(
            id = 1L,
            uuid = "ag-auto-1",
            tenantId = 1L,
            agentCode = "sales-bot",
            lifecycleStatus = AgentIdentityEntity.LIFECYCLE_ACTIVE,
            autonomyLevel = "L2_BOUNDED"
        )
        `when`(repo.findByUuid("ag-auto-1")).thenReturn(agent)

        val immunity = AgentRiskImmunityService(repo, publisher, null)
        val detector = AgentAnomalyDetector(immunity)

        repeat(5) {
            detector.recordDecisionOutcome(1L, "ag-auto-1", "DENY", "PERMISSION_DENIED")
        }
        assertEquals("L1_SUPERVISED", agent.autonomyLevel)
        assertEquals(AgentIdentityEntity.LIFECYCLE_ACTIVE, agent.lifecycleStatus)

        detector.recordDecisionOutcome(1L, "ag-auto-1", "DENY", "MANDATE_ARGS_MISMATCH")
        assertEquals(AgentIdentityEntity.LIFECYCLE_SUSPENDED, agent.lifecycleStatus)
    }

    @Test
    fun `AgentRagGuardSpiImpl resolves merged maxDataClassification and blocks suspended agent`() {
        val agentRepo = Mockito.mock(AgentIdentityRepository::class.java)
        val tplRepo = Mockito.mock(AgentTemplateRepository::class.java)
        `when`(tplRepo.findById(2L)).thenReturn(
            AgentTemplateEntity(id = 2L, boundary = """{"max_data_classification":"INTERNAL"}""")
        )
        `when`(agentRepo.findByUuid("ag-rag-1")).thenReturn(
            AgentIdentityEntity(
                id = 1L, uuid = "ag-rag-1", tenantId = 1L, templateId = 2L,
                lifecycleStatus = AgentIdentityEntity.LIFECYCLE_ACTIVE
            )
        )
        `when`(agentRepo.findByUuid("ag-rag-sus")).thenReturn(
            AgentIdentityEntity(
                id = 2L, uuid = "ag-rag-sus", tenantId = 1L, templateId = 2L,
                lifecycleStatus = AgentIdentityEntity.LIFECYCLE_SUSPENDED
            )
        )
        val spi = AgentRagGuardSpiImpl(agentRepo, tplRepo)
        val ok = spi.resolve(1L, "ag-rag-1")
        assertTrue(ok?.active == true)
        assertEquals("INTERNAL", ok?.maxDataClassification)

        val blocked = spi.resolve(1L, "ag-rag-sus")
        assertFalse(blocked?.active == true)
    }
}
