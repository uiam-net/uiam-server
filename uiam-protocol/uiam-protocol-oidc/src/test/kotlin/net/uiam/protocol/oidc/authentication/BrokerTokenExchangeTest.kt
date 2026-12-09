package net.uiam.protocol.oidc.authentication

import jakarta.servlet.http.HttpServletRequest
import org.jooq.DSLContext
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.Mockito
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken
import org.springframework.security.oauth2.core.OAuth2AuthenticationException
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.jwt.JwtClaimsSet
import net.uiam.authn.domain.model.AgentBrokerPolicy
import net.uiam.protocol.oidc.config.JwtTokenCustomizerConfig
import java.time.Instant

class BrokerTokenExchangeTest {

    @Test
    fun `AgentBrokerPolicy parses metadata fail-closed and enforces audience allowlist`() {
        assertNull(AgentBrokerPolicy.fromMetadata(null))
        assertNull(AgentBrokerPolicy.fromMetadata(mapOf("agent_broker_policy" to mapOf("enabled" to false))))

        val policy = AgentBrokerPolicy.fromMetadata(
            mapOf(
                "agent_broker_policy" to mapOf(
                    "enabled" to true,
                    "allowed_audiences" to listOf("lexcorp-dsh", "lexcorp-tool-sandbox"),
                    "allow_delegation_on_behalf_of" to true,
                    "allow_autonomous_issuance" to false,
                    "max_hosted_agents_per_tenant" to 99_999,
                    "unknown_tool_mode" to "DENY_BY_DEFAULT"
                )
            )
        )
        assertNotNull(policy)
        assertTrue(policy!!.enabled)
        assertTrue(policy.isAudienceAllowed(listOf("lexcorp-dsh")))
        assertFalse(policy.isAudienceAllowed(listOf("other-service")))
        assertFalse(policy.allowAutonomousIssuance)
        assertEquals(AgentBrokerPolicy.HARD_MAX_HOSTED_AGENTS_PER_TENANT, policy.maxHostedAgentsPerTenant)
        assertEquals(AgentBrokerPolicy.UNKNOWN_TOOL_DENY_BY_DEFAULT, policy.unknownToolMode)
    }

    @Test
    fun `converter extracts target_agent_uuid and rejects overly long values`() {
        val converter = OAuth2TokenExchangeAuthenticationConverter()
        val req = Mockito.mock(HttpServletRequest::class.java)
        val params = mapOf(
            "grant_type" to "urn:ietf:params:oauth:grant-type:token-exchange",
            "subject_token" to "s-jwt",
            "subject_token_type" to "urn:ietf:params:oauth:token-type:access_token",
            "target_agent_uuid" to "0195a000-0000-7000-8000-000000000010"
        )
        Mockito.`when`(req.getParameter(Mockito.anyString())).thenAnswer { params[it.getArgument(0)] }

        val token = converter.convert(req) as OAuth2TokenExchangeAuthenticationToken
        assertEquals("0195a000-0000-7000-8000-000000000010", token.targetAgentUuid)

        val badReq = Mockito.mock(HttpServletRequest::class.java)
        val badParams = params + ("target_agent_uuid" to "a".repeat(80))
        Mockito.`when`(badReq.getParameter(Mockito.anyString())).thenAnswer { badParams[it.getArgument(0)] }
        assertThrows<OAuth2AuthenticationException> { converter.convert(badReq) }
    }

    @Test
    fun `customizer emits hosted_by, agent_id and upstream external caller attribution on delegated and B9 tokens`() {
        val customizer = JwtTokenCustomizerConfig(Mockito.mock(DSLContext::class.java))

        // 1. Broker 人类委托态（来自外部 Codex 调用）
        val delegatedJwt = JwtClaimsSet.builder()
        val delegatedAuth = UsernamePasswordAuthenticationToken("alice", null).apply {
            details = mapOf(
                "tenant_id" to "1",
                "agent_id" to "ag-hosted-1",
                "autonomy_level" to "L2_BOUNDED",
                "hosted_by" to "lexcorp-saas",
                "caller_client_id" to "codex-cli",
                "client_trust_level" to "EXTERNAL_MCP_CLIENT",
                "delegation_mode" to "delegated",
                "act" to mapOf(
                    "sub" to "lexcorp-saas",
                    "client_id" to "lexcorp-saas",
                    "hosted_by" to "lexcorp-saas",
                    "agent_id" to "ag-hosted-1",
                    "caller_client_id" to "codex-cli"
                )
            )
        }
        customizer.customizeHumanToken(delegatedJwt, "10086", delegatedAuth)
        val dClaims = delegatedJwt.build().claims
        assertEquals("agent", dClaims["principal_type"])
        assertEquals("ag-hosted-1", dClaims["agent_id"])
        assertEquals("L2_BOUNDED", dClaims["autonomy_level"])
        assertEquals("lexcorp-saas", dClaims["hosted_by"])
        assertEquals("codex-cli", dClaims["caller_client_id"])
        assertEquals("EXTERNAL_MCP_CLIENT", dClaims["client_trust_level"])

        // 2. B9 外锚定执行态（workflow-runner + target_agent_uuid）
        val b9Jwt = JwtClaimsSet.builder()
        val b9Auth = UsernamePasswordAuthenticationToken("lexcorp-saas", null).apply {
            details = mapOf(
                "tenant_id" to "1",
                "external_tenant_id" to "saas-tenant-uuid-1",
                "subject_is_agent" to "true",
                "override_principal_type" to "workflow-runner",
                "external_execution" to true,
                "agent_id" to "ag-hosted-wf-1",
                "autonomy_level" to "L1_SUPERVISED",
                "hosted_by" to "lexcorp-saas",
                "act" to mapOf("sub" to "lexcorp-saas", "client_id" to "lexcorp-saas", "agent_id" to "ag-hosted-wf-1"),
                "extra_claims" to mapOf("run_uuid" to "run-123")
            )
        }
        customizer.customizeHumanToken(b9Jwt, "lexcorp-saas", b9Auth)
        val bClaims = b9Jwt.build().claims
        assertEquals("workflow-runner", bClaims["principal_type"])
        assertEquals("lexcorp-saas", bClaims["user_id"])
        assertEquals("ag-hosted-wf-1", bClaims["agent_id"])
        assertEquals("L1_SUPERVISED", bClaims["autonomy_level"])
        assertEquals("lexcorp-saas", bClaims["hosted_by"])
        assertEquals("run-123", bClaims["run_uuid"])
    }
}
