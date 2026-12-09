package net.uiam.protocol.oidc.authentication

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.core.ClientAuthenticationMethod
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings
import java.time.Duration
import java.time.Instant

class OAuth2TokenExchangeP1ATest {

    private fun baseClient(ttlSeconds: Long): RegisteredClient = RegisteredClient.withId("id-1")
        .clientId("agent-1")
        .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_POST)
        .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
        .tokenSettings(TokenSettings.builder().accessTokenTimeToLive(Duration.ofSeconds(ttlSeconds)).build())
        .build()

    @Test
    fun `applyMonotonicTtlCap picks minimum of client, template, and subject remaining TTL`() {
        val now = Instant.parse("2026-12-04T12:00:00Z")
        val client = baseClient(ttlSeconds = 3600)
        val gov = OAuth2TokenExchangeAuthenticationProvider.AgentDelegationGovernance(
            lifecycleStatus = "ACTIVE",
            aic = null,
            aicStatus = "PENDING",
            allowDelegation = true,
            maxDelegationDepth = 2,
            effectiveMaxTokenTtlSeconds = 900
        )

        val cappedByTemplate = OAuth2TokenExchangeAuthenticationProvider.applyMonotonicTtlCap(
            registeredClient = client,
            agentGov = gov,
            subjectExpiresAt = now.plusSeconds(1800),
            now = now
        )
        assertEquals(900L, cappedByTemplate.tokenSettings.accessTokenTimeToLive.seconds)

        val cappedBySubject = OAuth2TokenExchangeAuthenticationProvider.applyMonotonicTtlCap(
            registeredClient = client,
            agentGov = gov,
            subjectExpiresAt = now.plusSeconds(240),
            now = now
        )
        assertEquals(240L, cappedBySubject.tokenSettings.accessTokenTimeToLive.seconds)
    }
}
