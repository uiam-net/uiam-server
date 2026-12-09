package net.uiam.protocol.oidc.config

import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.crypto.ECDSASigner
import com.nimbusds.jose.jwk.Curve
import com.nimbusds.jose.jwk.gen.ECKeyGenerator
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Test
import org.springframework.mock.web.MockHttpServletRequest
import org.springframework.security.oauth2.jwt.JwtClaimsSet
import org.springframework.web.context.request.RequestContextHolder
import org.springframework.web.context.request.ServletRequestAttributes
import java.time.Instant
import java.util.Date

class DpopIssuanceAndA2aTest {

    @AfterEach
    fun tearDown() {
        RequestContextHolder.resetRequestAttributes()
    }

    @Test
    fun `applyDpopConfirmationIfPresent stamps cnf jkt when valid DPoP header is present`() {
        val ecKey = ECKeyGenerator(Curve.P_256).keyID("dpop-k1").generate()
        val pubJwk = ecKey.toPublicJWK()
        val header = JWSHeader.Builder(JWSAlgorithm.ES256)
            .type(JOSEObjectType("dpop+jwt"))
            .jwk(pubJwk)
            .build()
        val claims = JWTClaimsSet.Builder()
            .jwtID("jti-dpop-1")
            .claim("htm", "POST")
            .claim("htu", "https://iam.example.com/oauth2/token")
            .issueTime(Date.from(Instant.now()))
            .build()
        val proof = SignedJWT(header, claims).apply { sign(ECDSASigner(ecKey)) }.serialize()

        val req = MockHttpServletRequest("POST", "/oauth2/token").apply {
            scheme = "https"
            serverName = "iam.example.com"
            serverPort = 443
        }
        req.addHeader("DPoP", proof)
        RequestContextHolder.setRequestAttributes(ServletRequestAttributes(req))

        val builder = JwtClaimsSet.builder().subject("agent-sales")
        JwtTokenCustomizerConfig.applyDpopConfirmationIfPresent(builder)
        val built = builder.build()

        val cnf = built.claims["cnf"] as? Map<*, *>
        assertNotNull(cnf)
        assertEquals(pubJwk.computeThumbprint().toString(), cnf?.get("jkt"))
    }

    @Test
    fun `applyAgentClaims emits autonomous delegation_mode and agent metadata for Agent A`() {
        val builder = JwtClaimsSet.builder().subject("agent-a")
        JwtTokenCustomizerConfig.applyAgentClaims(
            jwt = builder,
            agentRow = JwtTokenCustomizerConfig.AgentRegistrationRow(
                agentUuid = "ag-a-uuid",
                aic = "AIC-A-001",
                autonomyLevel = "L2_BOUNDED",
                spaceId = 42L
            ),
            isMachine = true
        )
        val built = builder.build()
        assertEquals("agent", built.claims["principal_type"])
        assertEquals("ag-a-uuid", built.claims["agent_id"])
        assertEquals("autonomous", built.claims["delegation_mode"])
        assertEquals("L2_BOUNDED", built.claims["autonomy_level"])
        assertEquals("42", built.claims["space_id"])
    }
}
