package net.uiam.agent.immunity

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import org.mockito.Mockito.`when`
import org.springframework.context.ApplicationEventPublisher
import net.uiam.agent.domain.entity.AgentIdentityEntity
import net.uiam.agent.repository.AgentIdentityRepository
import net.uiam.agent.security.AgentGuardCacheInvalidator

class AgentRiskImmunityServiceTest {

    private val repo = Mockito.mock(AgentIdentityRepository::class.java)
    private val publisher = Mockito.mock(ApplicationEventPublisher::class.java)
    private val invalidator = Mockito.mock(AgentGuardCacheInvalidator::class.java)
    private val service = AgentRiskImmunityService(repo, publisher, invalidator)

    @Test
    fun `MEDIUM risk downgrades autonomy L2 to L1 and HIGH risk suspends agent`() {
        val agent = AgentIdentityEntity(
            id = 1L,
            uuid = "ag-imm-1",
            tenantId = 1L,
            agentCode = "ops-bot",
            lifecycleStatus = AgentIdentityEntity.LIFECYCLE_ACTIVE,
            autonomyLevel = "L2_BOUNDED"
        )
        `when`(repo.findByUuid("ag-imm-1")).thenReturn(agent)

        val med = service.intervene(1L, "ag-imm-1", AgentRiskInterventionReq(riskLevel = "MEDIUM"))
        assertEquals("DOWNGRADE_AUTONOMY", med.actionTaken)
        assertEquals("L1_SUPERVISED", med.currentAutonomyLevel)
        assertEquals(AgentIdentityEntity.LIFECYCLE_ACTIVE, med.currentLifecycleStatus)
        assertTrue(med.caepSignaled)

        val high = service.intervene(1L, "ag-imm-1", AgentRiskInterventionReq(riskLevel = "HIGH"))
        assertEquals("SUSPEND_AND_REVOKE_CAEP", high.actionTaken)
        assertEquals(AgentIdentityEntity.LIFECYCLE_SUSPENDED, high.currentLifecycleStatus)
        assertTrue(high.caepSignaled)
    }
}
