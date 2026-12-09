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
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.core.OAuth2AuthenticationException
import org.springframework.security.oauth2.jwt.JwtClaimsSet
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings
import net.uiam.protocol.oidc.config.JwtTokenCustomizerConfig
import java.time.Duration

/**
 * B9 受信任客户端 Token Exchange 扩展策略、Converter 提取与 Customizer claim 装配测试。
 */
class TokenExchangeClaimPolicyTest {

    private fun lexcorpPolicy(): TokenExchangeClaimPolicy = TokenExchangeClaimPolicy(
        allowedPrincipalTypes = setOf("workflow-runner", "chat-session", "preset-sync"),
        allowedExtraClaims = setOf("tenant_id", "run_uuid", "session_uuid", "trace_id"),
        allowExternalTenantId = true,
        ttlOverridesSeconds = mapOf("chat-session" to 86_400L),
        maxTtlSeconds = 86_400L
    )

    private fun registeredClient(policy: TokenExchangeClaimPolicy? = null): RegisteredClient {
        val csBuilder = ClientSettings.builder()
            .setting("uiam.tenant_id", 1L)
            .setting("uiam.application_id", 10L)
            .setting("uiam.is_machine", true)
        if (policy != null) {
            csBuilder.setting(TokenExchangeClaimPolicy.CLIENT_SETTING_KEY, policy)
        }
        return RegisteredClient.withId("10")
            .clientId("lexcorp-saas")
            .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
            .authorizationGrantType(OAuth2TokenExchangeAuthenticationToken.TOKEN_EXCHANGE_GRANT_TYPE)
            .scope("openid")
            .clientSettings(csBuilder.build())
            .tokenSettings(
                TokenSettings.builder()
                    .accessTokenTimeToLive(Duration.ofSeconds(900))
                    .build()
            )
            .build()
    }

    @Test
    fun `fromMetadata strips builtin principal types and reserved claims and caps ttl`() {
        val metadata = mapOf(
            "token_exchange_claim_policy" to mapOf(
                "allowed_principal_types" to listOf("workflow-runner", "chat-session", "machine", "agent", "user"),
                "allowed_extra_claims" to listOf("tenant_id", "run_uuid", "sub", "permissions", "aud", "act"),
                "allow_external_tenant_id" to true,
                "ttl_overrides_seconds" to mapOf("chat-session" to 999_999),
                "max_ttl_seconds" to 200_000
            )
        )

        val policy = TokenExchangeClaimPolicy.fromMetadata(metadata)
        assertNotNull(policy)
        assertEquals(setOf("workflow-runner", "chat-session"), policy!!.allowedPrincipalTypes)
        assertEquals(setOf("tenant_id", "run_uuid"), policy.allowedExtraClaims)
        assertTrue(policy.isExtraClaimAllowed("tenant_id"))
        assertTrue(policy.isExtraClaimAllowed("run_uuid"))
        assertFalse(policy.isExtraClaimAllowed("sub"))
        assertFalse(policy.isExtraClaimAllowed("permissions"))
        // 超出硬上限时封顶到 86400s
        assertEquals(86_400L, policy.resolveTtlOverrideSeconds("chat-session"))
        assertNull(policy.resolveTtlOverrideSeconds("workflow-runner"))
    }

    @Test
    fun `converter extracts B9 extra parameters and rejects overly long values`() {
        val converter = OAuth2TokenExchangeAuthenticationConverter()
        val req = Mockito.mock(HttpServletRequest::class.java)
        val params = mapOf(
            "grant_type" to "urn:ietf:params:oauth:grant-type:token-exchange",
            "subject_token" to "s-jwt",
            "subject_token_type" to "urn:ietf:params:oauth:token-type:access_token",
            "actor_token" to "a-jwt",
            "audience" to "lexcorp-dsh",
            "principal_type" to "workflow-runner",
            "tenant_id" to "0195a000-0000-7000-8000-000000000099",
            "run_uuid" to "run-123",
            "trace_id" to "trace-abc"
        )
        Mockito.`when`(req.getParameter(Mockito.anyString())).thenAnswer { params[it.getArgument(0)] }

        val token = converter.convert(req) as OAuth2TokenExchangeAuthenticationToken
        assertEquals("workflow-runner", token.requestedExtraClaims["principal_type"])
        assertEquals("0195a000-0000-7000-8000-000000000099", token.requestedExtraClaims["tenant_id"])
        assertEquals("run-123", token.requestedExtraClaims["run_uuid"])
        assertEquals("trace-abc", token.requestedExtraClaims["trace_id"])

        val badReq = Mockito.mock(HttpServletRequest::class.java)
        val badParams = params + ("run_uuid" to "x".repeat(200))
        Mockito.`when`(badReq.getParameter(Mockito.anyString())).thenAnswer { badParams[it.getArgument(0)] }
        assertThrows<OAuth2AuthenticationException> { converter.convert(badReq) }
    }

    @Test
    fun `unconfigured client ignores extra claims and preserves default ttl`() {
        val client = registeredClient(policy = null)
        val details = mutableMapOf<String, Any>("tenant_id" to "1")

        val effective = OAuth2TokenExchangeAuthenticationProvider.applyClaimPolicy(
            registeredClient = client,
            requestedExtraClaims = mapOf(
                "principal_type" to "workflow-runner",
                "tenant_id" to "external-tenant-uuid",
                "run_uuid" to "run-1"
            ),
            detailsMap = details
        )

        assertEquals(Duration.ofSeconds(900), effective.tokenSettings.accessTokenTimeToLive)
        assertNull(details["override_principal_type"])
        assertNull(details["external_tenant_id"])
        assertNull(details["extra_claims"])
        assertNull(details[TokenExchangeClaimPolicy.EXTERNAL_EXECUTION_CLAIM])
    }

    @Test
    fun `trusted client rejects unwhitelisted principal_type fail-closed`() {
        val client = registeredClient(policy = lexcorpPolicy())
        val details = mutableMapOf<String, Any>("tenant_id" to "1")

        assertThrows<OAuth2AuthenticationException> {
            OAuth2TokenExchangeAuthenticationProvider.applyClaimPolicy(
                registeredClient = client,
                requestedExtraClaims = mapOf("principal_type" to "evil-marker"),
                detailsMap = details
            )
        }
    }

    @Test
    fun `trusted client maps workflow-runner claims and overrides chat-session ttl to 24h`() {
        val client = registeredClient(policy = lexcorpPolicy())

        // 1. workflow-runner 保持 900s，带 tenant_id/run_uuid/trace_id + external_execution=true
        val wfDetails = mutableMapOf<String, Any>("tenant_id" to "1")
        val wfClient = OAuth2TokenExchangeAuthenticationProvider.applyClaimPolicy(
            registeredClient = client,
            requestedExtraClaims = mapOf(
                "principal_type" to "workflow-runner",
                "tenant_id" to "saas-tenant-uuid-1",
                "run_uuid" to "run-uuid-1",
                "trace_id" to "trace-1"
            ),
            detailsMap = wfDetails
        )
        assertEquals(Duration.ofSeconds(900), wfClient.tokenSettings.accessTokenTimeToLive)
        assertEquals("workflow-runner", wfDetails["override_principal_type"])
        assertEquals(true, wfDetails[TokenExchangeClaimPolicy.EXTERNAL_EXECUTION_CLAIM])
        assertEquals("saas-tenant-uuid-1", wfDetails["external_tenant_id"])
        assertEquals(mapOf("run_uuid" to "run-uuid-1", "trace_id" to "trace-1"), wfDetails["extra_claims"])

        // 2. chat-session 覆盖 TTL 到 86400s（24h），带 session_uuid
        val chatDetails = mutableMapOf<String, Any>("tenant_id" to "1")
        val chatClient = OAuth2TokenExchangeAuthenticationProvider.applyClaimPolicy(
            registeredClient = client,
            requestedExtraClaims = mapOf(
                "principal_type" to "chat-session",
                "tenant_id" to "saas-tenant-uuid-1",
                "session_uuid" to "sess-uuid-1"
            ),
            detailsMap = chatDetails
        )
        assertEquals(Duration.ofSeconds(86_400), chatClient.tokenSettings.accessTokenTimeToLive)
        assertEquals("chat-session", chatDetails["override_principal_type"])
        assertEquals(mapOf("session_uuid" to "sess-uuid-1"), chatDetails["extra_claims"])
    }

    @Test
    fun `customizer emits B9 external execution claims without overwriting by machine and emits membership_uuid for human`() {
        val customizer = JwtTokenCustomizerConfig(Mockito.mock(DSLContext::class.java))

        // 1. B9 外锚定执行令牌：principal_type 不被 act 覆盖为 machine，带 external_execution=true，不发人类 membership_uuid
        val b9Jwt = JwtClaimsSet.builder()
        val b9Auth = UsernamePasswordAuthenticationToken("lexcorp-saas", null).apply {
            details = mapOf(
                "tenant_id" to "1",
                "external_tenant_id" to "saas-tenant-uuid-1",
                "override_principal_type" to "workflow-runner",
                "external_execution" to true,
                "act" to mapOf("sub" to "lexcorp-saas", "client_id" to "lexcorp-saas"),
                "extra_claims" to mapOf(
                    "run_uuid" to "run-uuid-1",
                    "trace_id" to "trace-1",
                    "sub" to "forged-sub",
                    "permissions" to "system:*"
                ),
                "membership_uuid" to "should-not-emit"
            )
        }
        customizer.customizeHumanToken(b9Jwt, "20001", b9Auth)
        val b9Claims = b9Jwt.build().claims
        assertEquals("workflow-runner", b9Claims["principal_type"])
        assertEquals(true, b9Claims["external_execution"])
        assertEquals("saas-tenant-uuid-1", b9Claims["tenant_id"])
        assertEquals("run-uuid-1", b9Claims["run_uuid"])
        assertEquals("trace-1", b9Claims["trace_id"])
        assertEquals("lexcorp-saas", b9Claims["sub"])
        assertNull(b9Claims["permissions"])
        assertNull(b9Claims["membership_uuid"])

        // 2. 普通人类令牌：发 membership_uuid，保留 user_id/membership_id 原内部值
        val humanJwt = JwtClaimsSet.builder()
        val humanAuth = UsernamePasswordAuthenticationToken("alice", null).apply {
            details = mapOf(
                "tenant_id" to "1",
                "membership_uuid" to "0195a000-0000-7000-8000-000000000001"
            )
        }
        customizer.customizeHumanToken(humanJwt, "10086001", humanAuth)
        val humanClaims = humanJwt.build().claims
        assertEquals("10086001", humanClaims["user_id"])
        assertEquals("10086001", humanClaims["membership_id"])
        assertEquals("0195a000-0000-7000-8000-000000000001", humanClaims["membership_uuid"])
        assertNull(humanClaims["external_execution"])
    }

    @Test
    fun `B9 service principal exchange preserves user_id even when subject_is_agent is true`() {
        val customizer = JwtTokenCustomizerConfig(Mockito.mock(DSLContext::class.java))

        // 1. B9 服务主体换票（subject_token 为 client_credentials → subject_is_agent=true）：必须保留 user_id 满足 DSH/Sandbox 必检
        val b9SvcJwt = JwtClaimsSet.builder()
        val b9SvcAuth = UsernamePasswordAuthenticationToken("lexcorp-saas", null).apply {
            details = mapOf(
                "tenant_id" to "1",
                "external_tenant_id" to "saas-tenant-uuid-1",
                "subject_is_agent" to "true",
                "override_principal_type" to "workflow-runner",
                "external_execution" to true,
                "act" to mapOf("sub" to "lexcorp-saas", "client_id" to "lexcorp-saas"),
                "extra_claims" to mapOf("run_uuid" to "run-uuid-99")
            )
        }
        customizer.customizeHumanToken(b9SvcJwt, "lexcorp-saas", b9SvcAuth)
        val b9SvcClaims = b9SvcJwt.build().claims
        assertEquals("lexcorp-saas", b9SvcClaims["user_id"])
        assertEquals("lexcorp-saas", b9SvcClaims["sub"])
        assertEquals("workflow-runner", b9SvcClaims["principal_type"])
        assertEquals("saas-tenant-uuid-1", b9SvcClaims["tenant_id"])
        assertEquals("run-uuid-99", b9SvcClaims["run_uuid"])
        assertNotNull(b9SvcClaims["act"])
        assertNull(b9SvcClaims["membership_uuid"])

        // 2. 非 B9 自主 Agent-to-Agent 换票：仍不发射人类 user_id
        val a2aJwt = JwtClaimsSet.builder()
        val a2aAuth = UsernamePasswordAuthenticationToken("agent-a", null).apply {
            details = mapOf(
                "tenant_id" to "1",
                "subject_is_agent" to "true",
                "subject_agent_id" to "ag-uuid-a",
                "act" to mapOf("sub" to "agent-b", "client_id" to "agent-b", "agent_id" to "ag-uuid-b")
            )
        }
        customizer.customizeHumanToken(a2aJwt, "agent-a", a2aAuth)
        val a2aClaims = a2aJwt.build().claims
        assertNull(a2aClaims["user_id"])
        assertEquals("agent", a2aClaims["principal_type"])
    }

    @Test
    fun `B9 chat-session 24h ttl override is not truncated by 900s M2M subject token`() {
        val client = registeredClient(policy = lexcorpPolicy())
        val now = java.time.Instant.parse("2026-12-05T00:00:00Z")
        val m2mSubjectExpiresAt = now.plusSeconds(900)

        // 1. chat-session 显式命中 ttl_overrides_seconds=86400 → applyMonotonicTtlCap 不得砍回 900s
        val chatDetails = mutableMapOf<String, Any>("tenant_id" to "1")
        val chatPolicyClient = OAuth2TokenExchangeAuthenticationProvider.applyClaimPolicy(
            registeredClient = client,
            requestedExtraClaims = mapOf(
                "principal_type" to "chat-session",
                "tenant_id" to "saas-tenant-uuid-1",
                "session_uuid" to "sess-uuid-1"
            ),
            detailsMap = chatDetails
        )
        assertEquals(true, chatDetails[OAuth2TokenExchangeAuthenticationProvider.B9_TTL_OVERRIDE_APPLIED_KEY])
        val chatFinalClient = OAuth2TokenExchangeAuthenticationProvider.applyMonotonicTtlCap(
            registeredClient = chatPolicyClient,
            agentGov = null,
            subjectExpiresAt = m2mSubjectExpiresAt,
            now = now,
            honorExplicitPolicyTtl = chatDetails[OAuth2TokenExchangeAuthenticationProvider.B9_TTL_OVERRIDE_APPLIED_KEY] == true
        )
        assertEquals(Duration.ofSeconds(86_400), chatFinalClient.tokenSettings.accessTokenTimeToLive)

        // 2. workflow-runner 未配 ttl_overrides_seconds → 仍遵守单调递减，受 300s 源票剩余寿命约束
        val wfDetails = mutableMapOf<String, Any>("tenant_id" to "1")
        val wfPolicyClient = OAuth2TokenExchangeAuthenticationProvider.applyClaimPolicy(
            registeredClient = client,
            requestedExtraClaims = mapOf(
                "principal_type" to "workflow-runner",
                "tenant_id" to "saas-tenant-uuid-1",
                "run_uuid" to "run-uuid-1"
            ),
            detailsMap = wfDetails
        )
        assertNull(wfDetails[OAuth2TokenExchangeAuthenticationProvider.B9_TTL_OVERRIDE_APPLIED_KEY])
        val wfFinalClient = OAuth2TokenExchangeAuthenticationProvider.applyMonotonicTtlCap(
            registeredClient = wfPolicyClient,
            agentGov = null,
            subjectExpiresAt = now.plusSeconds(300),
            now = now,
            honorExplicitPolicyTtl = wfDetails[OAuth2TokenExchangeAuthenticationProvider.B9_TTL_OVERRIDE_APPLIED_KEY] == true
        )
        assertEquals(Duration.ofSeconds(300), wfFinalClient.tokenSettings.accessTokenTimeToLive)
    }
}
