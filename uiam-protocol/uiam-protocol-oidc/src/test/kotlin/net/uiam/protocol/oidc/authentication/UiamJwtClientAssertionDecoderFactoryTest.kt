package net.uiam.protocol.oidc.authentication

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.crypto.ECDSASigner
import com.nimbusds.jose.crypto.MACSigner
import com.nimbusds.jose.crypto.RSASSASigner
import com.nimbusds.jose.jwk.Curve
import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jose.jwk.gen.ECKeyGenerator
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator
import com.nimbusds.jwt.SignedJWT
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.springframework.security.oauth2.core.ClientAuthenticationMethod
import org.springframework.security.oauth2.core.OAuth2AuthenticationException
import org.springframework.security.oauth2.jose.jws.MacAlgorithm
import org.springframework.security.oauth2.jwt.BadJwtException
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.jwt.JwtValidationException
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient
import org.springframework.security.oauth2.server.authorization.context.AuthorizationServerContext
import org.springframework.security.oauth2.server.authorization.context.AuthorizationServerContextHolder
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings
import java.time.Instant
import java.util.Date
import java.util.UUID

/**
 * client_assertion 钉扎公钥验签器单测（integration-scenarios 025）：
 * 合法断言通过 / 未登记私钥 / 过期 / 错 aud → 拒绝；多 kid 轮换窗口；
 * ES256 白名单；client_secret_jwt 委托 SAS 默认 HMAC 路径。
 */
class UiamJwtClientAssertionDecoderFactoryTest {

    private lateinit var factory: UiamJwtClientAssertionDecoderFactory

    private val issuer = "http://auth.example.com"
    private val tokenAudience = "$issuer/oauth2/token"

    private val rsaKey = RSAKeyGenerator(2048).keyID("wb-2026-09").generate()
    private val rotatedKey = RSAKeyGenerator(2048).keyID("wb-2027-01").generate()
    private val attackerKey = RSAKeyGenerator(2048).keyID("attacker").generate()
    private val ecKey = ECKeyGenerator(Curve.P_256).keyID("ec-1").generate()

    @BeforeEach
    fun setUp() {
        factory = UiamJwtClientAssertionDecoderFactory()
        AuthorizationServerContextHolder.setContext(object : AuthorizationServerContext {
            override fun getIssuer(): String = this@UiamJwtClientAssertionDecoderFactoryTest.issuer
            override fun getAuthorizationServerSettings(): AuthorizationServerSettings =
                AuthorizationServerSettings.builder().build()
        })
    }

    @AfterEach
    fun tearDown() {
        AuthorizationServerContextHolder.resetContext()
    }

    private fun pinnedClient(jwkSetJson: String): RegisteredClient =
        RegisteredClient.withId("42")
            .clientId("demoapp")
            .clientAuthenticationMethod(ClientAuthenticationMethod.PRIVATE_KEY_JWT)
            .authorizationGrantType(org.springframework.security.oauth2.core.AuthorizationGrantType.CLIENT_CREDENTIALS)
            .redirectUri("http://localhost:8081/authorized")
            .clientSettings(
                ClientSettings.builder()
                    .setting(UiamJwtClientAssertionDecoderFactory.PINNED_JWK_SET, jwkSetJson)
                    .build()
            )
            .build()

    private fun rsaAssertion(
        key: com.nimbusds.jose.jwk.RSAKey,
        algorithm: JWSAlgorithm = JWSAlgorithm.RS256,
        issuerClaim: String = "demoapp",
        subjectClaim: String = "demoapp",
        audience: String = tokenAudience,
        expiresAt: Instant = Instant.now().plusSeconds(60)
    ): String {
        val claims = com.nimbusds.jwt.JWTClaimsSet.Builder()
            .issuer(issuerClaim)
            .subject(subjectClaim)
            .audience(listOf(audience))
            .expirationTime(Date.from(expiresAt))
            .jwtID(UUID.randomUUID().toString())
            .build()
        val jwt = SignedJWT(JWSHeader.Builder(algorithm).keyID(key.keyID).build(), claims)
        jwt.sign(RSASSASigner(key))
        return jwt.serialize()
    }

    @Test
    fun `valid rs256 assertion signed by pinned key decodes`() {
        val client = pinnedClient(JWKSet(rsaKey.toPublicJWK()).toString())

        val jwt: Jwt = factory.createDecoder(client).decode(
            rsaAssertion(key = rsaKey)
        )

        assertEquals("demoapp", jwt.claims["iss"])
        assertEquals("demoapp", jwt.subject)
        assertTrue(jwt.audience.orEmpty().contains(tokenAudience))
    }

    @Test
    fun `assertion signed by unregistered key is rejected`() {
        // 钉扎集合只有 wb-2026-09；attacker 的 kid 不在集合里
        val client = pinnedClient(JWKSet(rsaKey.toPublicJWK()).toString())

        assertThrows(BadJwtException::class.java) {
            factory.createDecoder(client).decode(rsaAssertion(key = attackerKey))
        }
    }

    @Test
    fun `expired assertion is rejected`() {
        val client = pinnedClient(JWKSet(rsaKey.toPublicJWK()).toString())

        // 过期在 Nimbus 解析层即被拒（DefaultJWTClaimsVerifier 检查 exp/nbf），
        // 包装为 BadJwtException——无论哪层拒绝，最终都表现为 401 invalid_client
        assertThrows(BadJwtException::class.java) {
            factory.createDecoder(client).decode(
                rsaAssertion(key = rsaKey, expiresAt = Instant.now().minusSeconds(60))
            )
        }
    }

    @Test
    fun `assertion with wrong audience is rejected`() {
        val client = pinnedClient(JWKSet(rsaKey.toPublicJWK()).toString())

        assertThrows(JwtValidationException::class.java) {
            factory.createDecoder(client).decode(
                rsaAssertion(key = rsaKey, audience = "https://evil.example.com/token")
            )
        }
    }

    @Test
    fun `private key client without pinned jwk set yields invalid_client`() {
        val client = RegisteredClient.withId("42")
            .clientId("demoapp")
            .clientAuthenticationMethod(ClientAuthenticationMethod.PRIVATE_KEY_JWT)
            .authorizationGrantType(org.springframework.security.oauth2.core.AuthorizationGrantType.CLIENT_CREDENTIALS)
            .redirectUri("http://localhost:8081/authorized")
            .clientSettings(ClientSettings.builder().build())
            .build()

        val ex = assertThrows(OAuth2AuthenticationException::class.java) {
            factory.createDecoder(client)
        }
        assertEquals("invalid_client", ex.error.errorCode)
    }

    @Test
    fun `es256 assertion is accepted within algorithm whitelist`() {
        val client = pinnedClient(JWKSet(ecKey.toPublicJWK()).toString())

        val claims = com.nimbusds.jwt.JWTClaimsSet.Builder()
            .issuer("demoapp").subject("demoapp")
            .audience(listOf(tokenAudience))
            .expirationTime(Date.from(Instant.now().plusSeconds(60)))
            .jwtID(UUID.randomUUID().toString())
            .build()
        val assertion = SignedJWT(JWSHeader.Builder(JWSAlgorithm.ES256).keyID(ecKey.keyID).build(), claims)
            .apply { sign(ECDSASigner(ecKey)) }
            .serialize()

        assertEquals("demoapp", factory.createDecoder(client).decode(assertion).subject)
    }

    @Test
    fun `rotated jwk set picks new kid without restart`() {
        // 轮换窗口：新旧公钥并存（PUT 新 JWK Set 全量替换），新旧私钥都能通过
        val rotatedSet = JWKSet(listOf(rsaKey.toPublicJWK(), rotatedKey.toPublicJWK())).toString()
        val client = pinnedClient(rotatedSet)
        val decoder = factory.createDecoder(client)

        assertEquals("demoapp", decoder.decode(rsaAssertion(key = rsaKey)).subject)
        assertEquals("demoapp", decoder.decode(rsaAssertion(key = rotatedKey)).subject)
    }

    @Test
    fun `client secret jwt delegates to stock sas factory`() {
        val secret = "cs-0123456789abcdef0123456789abcdef"
        val client = RegisteredClient.withId("43")
            .clientId("m2m-app")
            .clientSecret(secret)
            .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_JWT)
            .authorizationGrantType(org.springframework.security.oauth2.core.AuthorizationGrantType.CLIENT_CREDENTIALS)
            .redirectUri("http://localhost:8081/authorized")
            .clientSettings(
                ClientSettings.builder()
                    .tokenEndpointAuthenticationSigningAlgorithm(MacAlgorithm.HS256)
                    .build()
            )
            .build()

        val claims = com.nimbusds.jwt.JWTClaimsSet.Builder()
            .issuer("m2m-app").subject("m2m-app")
            .audience(listOf(tokenAudience))
            .expirationTime(Date.from(Instant.now().plusSeconds(60)))
            .jwtID(UUID.randomUUID().toString())
            .build()
        val assertion = SignedJWT(JWSHeader.Builder(JWSAlgorithm.HS256).build(), claims)
            .apply { sign(MACSigner(secret)) }
            .serialize()

        assertEquals("m2m-app", factory.createDecoder(client).decode(assertion).subject)
    }
}
