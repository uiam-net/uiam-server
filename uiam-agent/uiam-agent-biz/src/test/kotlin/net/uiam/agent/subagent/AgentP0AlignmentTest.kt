package net.uiam.agent.subagent

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.crypto.MACSigner
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import org.mockito.Mockito.`when`
import org.springframework.beans.factory.ObjectProvider
import org.springframework.http.MediaType
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.jwt.JwtClaimsSet
import org.springframework.security.oauth2.jwt.JwtEncoder
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.status
import org.springframework.test.web.servlet.setup.MockMvcBuilders
import net.uiam.agent.controller.federation.SsfDiscoveryController
import net.uiam.agent.controller.federation.WorkloadIdentityController
import net.uiam.agent.controller.federation.WorkloadTokenExchangeReq
import net.uiam.agent.domain.entity.AgentIdentityEntity
import net.uiam.agent.repository.AgentIdentityRepository
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.TenantEntity
import net.uiam.core.repository.TenantRepository
import java.time.Instant
import java.util.Date

class AgentP0AlignmentTest {

    @AfterEach
    fun tearDown() {
        RequestContext.clear()
    }

    @Test
    fun `POST sub-tokens introspect accepts body subToken without putting JWT in URL`() {
        val service = Mockito.mock(EphemeralSubAgentService::class.java)
        `when`(service.introspectSubToken(7L, "header.payload.sig")).thenReturn(
            EphemeralSubTokenIntrospectResp(
                active = true,
                parentAgentUuid = "ag-1",
                taskId = "task-1",
                subAgentRole = "worker",
                grantedScopes = listOf("tool:run")
            )
        )
        RequestContext.setTenantId(7L)
        val mvc = MockMvcBuilders.standaloneSetup(EphemeralSubAgentController(service)).build()

        mvc.perform(
            post("/v1/agents/sub-tokens/introspect")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""{"subToken":"header.payload.sig"}""")
        )
            .andExpect(status().isOk)
            .andExpect(jsonPath("$.active").value(true))
            .andExpect(jsonPath("$.taskId").value("task-1"))
    }

    @Test
    @Suppress("UNCHECKED_CAST")
    fun `workload token exchange uses configured issuerUrl and custom audience`() {
        val tenantRepo = Mockito.mock(TenantRepository::class.java)
        val agentRepo = Mockito.mock(AgentIdentityRepository::class.java)
        `when`(tenantRepo.findTenantByCode("acme")).thenReturn(TenantEntity(id = 1L, code = "acme", name = "Acme"))
        `when`(agentRepo.findByAgentCode(1L, "lexcorp-worker")).thenReturn(
            AgentIdentityEntity(
                id = 10L,
                uuid = "ag-uuid-10",
                tenantId = 1L,
                agentCode = "lexcorp-worker",
                lifecycleStatus = AgentIdentityEntity.LIFECYCLE_ACTIVE,
                autonomyLevel = "L2_BOUNDED"
            )
        )

        var capturedClaims: JwtClaimsSet? = null
        val encoder = JwtEncoder { params ->
            capturedClaims = params.claims
            Jwt.withTokenValue("wkld.jwt.value")
                .header("alg", "RS256")
                .claims { it.putAll(params.claims.claims) }
                .build()
        }
        val encoderProvider = Mockito.mock(ObjectProvider::class.java) as ObjectProvider<JwtEncoder>
        `when`(encoderProvider.ifAvailable).thenReturn(encoder)

        val controller = WorkloadIdentityController(
            tenantRepository = tenantRepo,
            agentIdentityRepository = agentRepo,
            allowedIssuersRaw = "https://k8s.cluster.local",
            jwksUrisRaw = "",
            jwtEncoderProvider = encoderProvider,
            expectedAudience = "uiam",
            requireJwks = false,
            mcpSecurityPropertiesProvider = null,
            issuerUrl = "https://iam.example.com/"
        )

        val subjectJwt = SignedJWT(
            JWSHeader(JWSAlgorithm.HS256),
            JWTClaimsSet.Builder()
                .issuer("https://k8s.cluster.local")
                .subject("system:serviceaccount:lexcorp:lexcorp-worker")
                .audience("uiam")
                .expirationTime(Date.from(Instant.now().plusSeconds(300)))
                .build()
        ).apply {
            sign(MACSigner("01234567890123456789012345678901"))
        }.serialize()

        val resp = controller.exchangeWorkloadToken(
            WorkloadTokenExchangeReq(
                subjectToken = subjectJwt,
                agentCode = "lexcorp-worker",
                tenantCode = "acme",
                audience = "lexcorp-dsh"
            )
        )

        assertEquals("wkld.jwt.value", resp.accessToken)
        assertEquals("https://iam.example.com", capturedClaims?.claims?.get("iss")?.toString())
        assertEquals(listOf("lexcorp-dsh"), capturedClaims?.audience)
    }

    @Test
    fun `ssf discovery aligns with uiam oauth2 issuer url`() {
        val controller = SsfDiscoveryController("https://iam.example.com/")
        val config = controller.ssfConfiguration()
        assertEquals("https://iam.example.com", config["issuer"])
        assertEquals("https://iam.example.com/oidc/jwks", config["jwks_uri"])
    }
}
