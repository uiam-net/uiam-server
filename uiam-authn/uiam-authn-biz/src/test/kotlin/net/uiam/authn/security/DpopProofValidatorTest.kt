package net.uiam.authn.security

import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.crypto.ECDSASigner
import com.nimbusds.jose.jwk.Curve
import com.nimbusds.jose.jwk.gen.ECKeyGenerator
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import tech.zhenbei.unilibs.rest.problem.ProblemException
import java.time.Instant
import java.util.Date

class DpopProofValidatorTest {

    @Test
    fun `verifies valid DPoP proof and rejects jti replay`() {
        val ecJwk = ECKeyGenerator(Curve.P_256).keyID("k1").generate()
        val publicJwk = ecJwk.toPublicJWK()
        val header = JWSHeader.Builder(JWSAlgorithm.ES256)
            .type(JOSEObjectType("dpop+jwt"))
            .jwk(publicJwk)
            .build()
        val claims = JWTClaimsSet.Builder()
            .jwtID("jti-unique-1")
            .claim("htm", "POST")
            .claim("htu", "https://iam.example.com/v1/agents/outbound/authorize")
            .issueTime(Date.from(Instant.now()))
            .build()
        val jwt = SignedJWT(header, claims)
        jwt.sign(ECDSASigner(ecJwk))
        val proof = jwt.serialize()

        val validator = DpopProofValidator()
        val jkt = validator.verifyProof(
            dpopHeader = proof,
            httpMethod = "POST",
            httpUri = "https://iam.example.com/v1/agents/outbound/authorize?foo=bar",
            expectedJkt = publicJwk.computeThumbprint().toString()
        )
        assertEquals(publicJwk.computeThumbprint().toString(), jkt)

        // 重放同一个 jti 必须被拒绝
        assertThrows(ProblemException::class.java) {
            validator.verifyProof(
                dpopHeader = proof,
                httpMethod = "POST",
                httpUri = "https://iam.example.com/v1/agents/outbound/authorize"
            )
        }
    }
}
