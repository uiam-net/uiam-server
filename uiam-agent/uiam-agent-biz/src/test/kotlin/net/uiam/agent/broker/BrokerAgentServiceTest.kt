package net.uiam.agent.broker

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.Mockito
import org.mockito.Mockito.mock
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.springframework.beans.factory.ObjectProvider
import org.springframework.context.ApplicationEventPublisher
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken
import net.uiam.agent.domain.entity.AgentIdentityEntity
import net.uiam.agent.domain.entity.AgentTemplateEntity
import net.uiam.agent.domain.event.AgentLifecycleEvent
import net.uiam.agent.repository.AgentIdentityRepository
import net.uiam.agent.repository.AgentTemplateRepository
import net.uiam.authz.service.IRoleService
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.repository.MembershipRepository
import tech.zhenbei.unilibs.rest.problem.ProblemException
import java.time.Instant

class BrokerAgentServiceTest {

    private val agentRepo = mock(AgentIdentityRepository::class.java)
    private val templateRepo = mock(AgentTemplateRepository::class.java)
    private val membershipRepo = mock(MembershipRepository::class.java)
    private val roleService = mock(IRoleService::class.java)
    private val eventPublisher = mock(ApplicationEventPublisher::class.java)

    @Suppress("UNCHECKED_CAST")
    private val roleProvider = mock(ObjectProvider::class.java) as ObjectProvider<IRoleService>
    @Suppress("UNCHECKED_CAST")
    private val eventProvider = mock(ObjectProvider::class.java) as ObjectProvider<ApplicationEventPublisher>

    private lateinit var service: BrokerAgentService

    @BeforeEach
    fun setUp() {
        `when`(roleProvider.ifAvailable).thenReturn(roleService)
        `when`(eventProvider.ifAvailable).thenReturn(eventPublisher)
        service = BrokerAgentService(
            agentIdentityRepository = agentRepo,
            agentTemplateRepository = templateRepo,
            membershipRepository = membershipRepo,
            roleServiceProvider = roleProvider,
            quotaServiceProvider = null,
            eventPublisherProvider = eventProvider
        )
        RequestContext.setTenantId(1L)
        RequestContext.setTenantCode("acme")
        RequestContext.setUserId(100L)
    }

    @AfterEach
    fun tearDown() {
        RequestContext.clear()
        SecurityContextHolder.clearContext()
    }

    private fun authenticateBroker(clientId: String, metadataJson: String?) {
        val jwt = Jwt.withTokenValue("tok")
            .header("alg", "RS256")
            .subject(clientId)
            .claim("client_id", clientId)
            .issuedAt(Instant.now())
            .expiresAt(Instant.now().plusSeconds(300))
            .build()
        SecurityContextHolder.getContext().authentication = JwtAuthenticationToken(jwt)
        `when`(agentRepo.findBrokerApplicationByClientId(clientId)).thenReturn(
            AgentIdentityRepository.BrokerApplicationRecord(
                id = 50L,
                uuid = "app-uuid-50",
                clientId = clientId,
                tenantId = 1L,
                customClientMetadata = metadataJson
            )
        )
    }

    @Test
    fun `rejects caller when agent_broker_policy is missing or disabled`() {
        authenticateBroker("plain-m2m", """{"agent_broker_policy":{"enabled":false}}""")

        assertThrows(ProblemException::class.java) {
            service.upsert("preset-1", BrokerAgentUpsertReq(displayName = "Travel Planner"))
        }
    }

    @Test
    fun `creates PLATFORM_HOSTED agent with native AGENT membership, template roles, and org mount`() {
        authenticateBroker("lexcorp-saas", """{"agent_broker_policy":{"enabled":true,"max_hosted_agents_per_tenant":100}}""")
        `when`(agentRepo.findByBrokerAndExternalId(1L, 50L, "preset-uuid-1")).thenReturn(null)
        `when`(agentRepo.countActiveHostedByBroker(1L, 50L)).thenReturn(0L)
        `when`(agentRepo.resolveSpaceId(1L, "space-uuid-1")).thenReturn(200L)
        `when`(agentRepo.spaceUuidById(200L)).thenReturn("space-uuid-1")
        `when`(agentRepo.ownerTeamIdByUuid("team-uuid-1")).thenReturn(300L)
        `when`(agentRepo.ownerTeamUuidById(300L)).thenReturn("team-uuid-1")
        `when`(agentRepo.ownerUserIdByUuid("owner-uuid-1")).thenReturn(400L)
        `when`(agentRepo.ownerUserUuidById(400L)).thenReturn("owner-uuid-1")
        `when`(agentRepo.nextId()).thenReturn(9001L)
        `when`(agentRepo.findMembershipUuidById(7001L)).thenReturn("mem-uuid-7001")
        `when`(templateRepo.findByCode(1L, "travel-expert", null)).thenReturn(
            AgentTemplateEntity(
                id = 88L,
                uuid = "tpl-uuid-88",
                code = "travel-expert",
                name = "Travel Expert",
                status = 1,
                roleIds = "[11, 12]",
                defaultAutonomyLevel = "L2_BOUNDED",
                allowDelegation = true,
                maxDelegationDepth = 2
            )
        )
        `when`(templateRepo.findById(88L)).thenReturn(
            AgentTemplateEntity(id = 88L, uuid = "tpl-uuid-88", code = "travel-expert", name = "Travel Expert", status = 1)
        )
        Mockito.doAnswer { inv ->
            val m = inv.getArgument<MembershipEntity>(0)
            m.id = 7001L
            m.uuid = "mem-uuid-7001"
            1
        }.`when`(membershipRepo).insertMembership(Mockito.any() ?: MembershipEntity())

        val resp = service.upsert(
            "preset-uuid-1",
            BrokerAgentUpsertReq(
                displayName = "行程规划官",
                description = "负责行程规划",
                templateCode = "travel-expert",
                spaceUuid = "space-uuid-1",
                ownerTeamUuid = "team-uuid-1",
                ownerUserUuid = "owner-uuid-1"
            )
        )

        assertTrue(resp.created)
        assertEquals(AgentIdentityEntity.HOSTING_PLATFORM_HOSTED, resp.hostingMode)
        assertEquals(AgentIdentityEntity.LIFECYCLE_ACTIVE, resp.lifecycleStatus)
        assertEquals("L2_BOUNDED", resp.autonomyLevel)
        assertEquals("space-uuid-1", resp.spaceUuid)
        assertEquals("mem-uuid-7001", resp.membershipUuid)
        assertEquals("tpl-uuid-88", resp.templateUuid)

        val entityCaptor = ArgumentCaptor.forClass(AgentIdentityEntity::class.java)
        verify(agentRepo).insert(entityCaptor.capture() ?: AgentIdentityEntity())
        val saved = entityCaptor.value
        assertNull(saved.applicationId, "PLATFORM_HOSTED 不得创建独立 OAuth Application")
        assertEquals(50L, saved.brokerApplicationId)
        assertEquals(7001L, saved.membershipId)

        verify(roleService).assignToMachine(7001L, 11L, 100L, null)
        verify(roleService).assignToMachine(7001L, 12L, 100L, null)
        verify(agentRepo).upsertPrimaryOrgRelation(1L, 200L, 300L, 7001L)
        verify(eventPublisher).publishEvent(
            Mockito.any(AgentLifecycleEvent::class.java)
                ?: AgentLifecycleEvent("x", "x", null, 1L, null, 0L, null, null)
        )
    }

    @Test
    fun `idempotent upsert never unsuspends or promotes downgraded autonomy level`() {
        authenticateBroker("lexcorp-saas", """{"agent_broker_policy":{"enabled":true}}""")
        val existing = AgentIdentityEntity(
            id = 9001L,
            uuid = "ag-uuid-1",
            tenantId = 1L,
            spaceId = 200L,
            applicationId = null,
            hostingMode = AgentIdentityEntity.HOSTING_PLATFORM_HOSTED,
            brokerApplicationId = 50L,
            membershipId = 7001L,
            externalAgentSystem = "lexcorp-saas",
            externalAgentId = "preset-uuid-1",
            displayName = "旧名",
            lifecycleStatus = AgentIdentityEntity.LIFECYCLE_SUSPENDED,
            autonomyLevel = "L1_SUPERVISED",
            allowDelegation = true,
            maxTokenTtlOverride = 300
        )
        `when`(agentRepo.findByBrokerAndExternalId(1L, 50L, "preset-uuid-1")).thenReturn(existing)

        // Broker 试图传 L3_AUTONOMOUS 与更长 TTL 3600 → 必须被只严不宽护栏拦下
        val resp = service.upsert(
            "preset-uuid-1",
            BrokerAgentUpsertReq(
                displayName = "新展示名",
                autonomyLevel = "L3_AUTONOMOUS",
                maxTokenTtlOverride = 3600
            )
        )

        assertFalse(resp.created)
        assertEquals("新展示名", resp.displayName)
        assertEquals(AgentIdentityEntity.LIFECYCLE_SUSPENDED, resp.lifecycleStatus, "Broker 同步绝不得解封 SUSPENDED")
        assertEquals("L1_SUPERVISED", resp.autonomyLevel, "Broker 同步绝不得提升已降级自主度")
        assertEquals(300, existing.maxTokenTtlOverride, "Broker 同步绝不得放宽 TTL 上限")
    }

    @Test
    fun `retire disables underlying membership and publishes retired lifecycle event`() {
        authenticateBroker("lexcorp-saas", """{"agent_broker_policy":{"enabled":true}}""")
        val existing = AgentIdentityEntity(
            id = 9001L,
            uuid = "ag-uuid-1",
            tenantId = 1L,
            spaceId = 200L,
            hostingMode = AgentIdentityEntity.HOSTING_PLATFORM_HOSTED,
            brokerApplicationId = 50L,
            membershipId = 7001L,
            externalAgentId = "preset-uuid-1",
            lifecycleStatus = AgentIdentityEntity.LIFECYCLE_ACTIVE
        )
        `when`(agentRepo.findByBrokerAndExternalId(1L, 50L, "preset-uuid-1")).thenReturn(existing)
        `when`(agentRepo.resolveAgentMembershipId(existing)).thenReturn(7001L)
        val agentMem = MembershipEntity(id = 7001L, tenantId = 1L, status = MembershipEntity.STATUS_ACTIVE)
        `when`(membershipRepo.findMembershipById(7001L)).thenReturn(agentMem)

        val resp = service.retire("preset-uuid-1")

        assertTrue(resp.retired)
        assertEquals(AgentIdentityEntity.LIFECYCLE_RETIRED, resp.lifecycleStatus)
        assertEquals(MembershipEntity.STATUS_DISABLED, agentMem.status)
        verify(membershipRepo).updateMembership(agentMem)
        val eventCaptor = ArgumentCaptor.forClass(AgentLifecycleEvent::class.java)
        verify(eventPublisher).publishEvent(
            eventCaptor.capture()
                ?: AgentLifecycleEvent("x", "x", null, 1L, null, 0L, null, null)
        )
        assertEquals("agent.retired", eventCaptor.value.eventType)
        assertNotNull(eventCaptor.value.agentId)
    }
}
