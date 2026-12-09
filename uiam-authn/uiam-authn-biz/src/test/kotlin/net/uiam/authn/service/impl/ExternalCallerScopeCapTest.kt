package net.uiam.authn.service.impl

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import org.springframework.security.oauth2.jwt.Jwt
import net.uiam.authn.repository.ApplicationRepository
import java.time.Instant

class ExternalCallerScopeCapTest {

    @Test
    fun `capByExternalCallerScopes restricts UNTRUSTED_DCR and EXTERNAL_MCP_CLIENT tokens to granted business scopes`() {
        val service = TokenExchangeServiceImpl(Mockito.mock(ApplicationRepository::class.java), null)
        val allPerms = setOf("lexcorp:kb:read", "lexcorp:workflow:run", "admin:user:delete")

        val dcrJwt = Jwt.withTokenValue("t1")
            .header("alg", "RS256")
            .subject("alice")
            .claim("client_trust_level", "UNTRUSTED_DCR")
            .claim("scope", "openid profile lexcorp:kb:*")
            .issuedAt(Instant.now())
            .expiresAt(Instant.now().plusSeconds(300))
            .build()
        assertEquals(setOf("lexcorp:kb:read"), service.capByExternalCallerScopes(dcrJwt, allPerms))

        val noBizScopeJwt = Jwt.withTokenValue("t2")
            .header("alg", "RS256")
            .subject("alice")
            .claim("client_trust_level", "EXTERNAL_MCP_CLIENT")
            .claim("scope", "openid profile")
            .issuedAt(Instant.now())
            .expiresAt(Instant.now().plusSeconds(300))
            .build()
        assertEquals(emptySet<String>(), service.capByExternalCallerScopes(noBizScopeJwt, allPerms))

        val firstPartyJwt = Jwt.withTokenValue("t3")
            .header("alg", "RS256")
            .subject("alice")
            .claim("scope", "openid profile")
            .issuedAt(Instant.now())
            .expiresAt(Instant.now().plusSeconds(300))
            .build()
        assertEquals(allPerms, service.capByExternalCallerScopes(firstPartyJwt, allPerms))
    }
}
