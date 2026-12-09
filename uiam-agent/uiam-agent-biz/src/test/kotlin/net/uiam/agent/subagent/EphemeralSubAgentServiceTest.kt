package net.uiam.agent.subagent

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import org.mockito.Mockito.`when`
import net.uiam.agent.domain.entity.AgentIdentityEntity
import net.uiam.agent.repository.AgentIdentityRepository
import tech.zhenbei.unilibs.rest.problem.ProblemException

class EphemeralSubAgentServiceTest {

    private val repo = Mockito.mock(AgentIdentityRepository::class.java)
    private val service = EphemeralSubAgentService(repo, null)

    @Test
    fun `issues subset-scoped ephemeral sub-token and cascades revocation by taskId`() {
        `when`(repo.findByUuid("ag-parent-1")).thenReturn(
            AgentIdentityEntity(
                id = 10L,
                uuid = "ag-parent-1",
                tenantId = 1L,
                agentCode = "planner",
                lifecycleStatus = AgentIdentityEntity.LIFECYCLE_ACTIVE
            )
        )

        // 超越父权限 -> 拒绝
        assertThrows(ProblemException::class.java) {
            service.issueSubToken(
                1L,
                EphemeralSubTokenReq(
                    parentAgentUuid = "ag-parent-1",
                    taskId = "task-99",
                    requestedScopes = listOf("doc:read", "admin:delete"),
                    parentPermissions = listOf("doc:read")
                )
            )
        }

        // 严格子集 + TTL 钳制上限 1800s
        val issued = service.issueSubToken(
            1L,
            EphemeralSubTokenReq(
                parentAgentUuid = "ag-parent-1",
                taskId = "task-99",
                subAgentRole = "researcher",
                requestedScopes = listOf("doc:read"),
                parentPermissions = listOf("doc:read", "doc:list"),
                ttlSeconds = 9999L
            )
        )
        assertTrue(issued.subToken.startsWith("sub_"))
        assertEquals(1800L, issued.expiresIn)
        assertTrue(service.introspectSubToken(1L, issued.subToken).active)

        // 按 task_id 级联吊销
        val revokedCount = service.revokeByTaskId(1L, "task-99")
        assertEquals(1, revokedCount)
        assertFalse(service.introspectSubToken(1L, issued.subToken).active)
    }

    @Test
    fun `issues RS256 JWT with configured issuerUrl and custom audience`() {
        `when`(repo.findByUuid("ag-parent-2")).thenReturn(
            AgentIdentityEntity(
                id = 20L,
                uuid = "ag-parent-2",
                tenantId = 1L,
                agentCode = "coder",
                lifecycleStatus = AgentIdentityEntity.LIFECYCLE_ACTIVE
            )
        )

        var capturedClaims: org.springframework.security.oauth2.jwt.JwtClaimsSet? = null
        val encoder = org.springframework.security.oauth2.jwt.JwtEncoder { params ->
            capturedClaims = params.claims
            org.springframework.security.oauth2.jwt.Jwt.withTokenValue("header.payload.sig")
                .header("alg", "RS256")
                .claims { it.putAll(params.claims.claims) }
                .build()
        }
        val provider = Mockito.mock(org.springframework.beans.factory.ObjectProvider::class.java) as
            org.springframework.beans.factory.ObjectProvider<org.springframework.security.oauth2.jwt.JwtEncoder>
        `when`(provider.ifAvailable).thenReturn(encoder)

        val jwtService = EphemeralSubAgentService(
            agentIdentityRepository = repo,
            redisProvider = null,
            jwtEncoderProvider = provider,
            issuerUrl = "https://iam.example.com/"
        )

        val resp = jwtService.issueSubToken(
            1L,
            EphemeralSubTokenReq(
                parentAgentUuid = "ag-parent-2",
                taskId = "task-100",
                subAgentRole = "executor",
                requestedScopes = listOf("tool:run"),
                parentPermissions = listOf("tool:run"),
                audience = "lexcorp-dsh"
            )
        )

        assertEquals("header.payload.sig", resp.subToken)
        assertEquals("https://iam.example.com", capturedClaims?.claims?.get("iss")?.toString())
        assertEquals(listOf("lexcorp-dsh"), capturedClaims?.audience)
        assertEquals("task-100", capturedClaims?.claims?.get("task_id"))
    }
}
