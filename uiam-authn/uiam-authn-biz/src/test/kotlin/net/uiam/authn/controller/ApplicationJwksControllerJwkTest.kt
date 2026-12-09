package net.uiam.authn.controller

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.crypto.RSASSASigner
import com.nimbusds.jose.crypto.RSASSAVerifier
import com.nimbusds.jose.jwk.RSAKey
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import net.minidev.json.JSONObject
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import net.uiam.authn.domain.entity.ApplicationKeyEntity
import net.uiam.authn.domain.resp.ApplicationKeyResp
import net.uiam.authn.util.JwkConverter
import net.uiam.authn.util.RsaKeyGenerator
import java.security.interfaces.RSAPublicKey
import java.time.Instant

/**
 * 验证对外 JWKS 端点返回的真实公钥可被外部消费者（如 Higress 网关）用于离线验签。
 *
 * 这是修复 `/oauth2/jwks.json` 占位符 bug 的回归测试：覆盖完整的
 * 「生成密钥对 → 用私钥签发 JWT → 用 JWKS 暴露的公钥离线验签」闭环，
 * 并保证 n/e 与 nimbus 原生 RSAKey 编码完全一致（避免高位前导零导致的互操作失败）。
 */
class ApplicationJwksControllerJwkTest {

    private val kid = "test-app-1700000000000-abc"

    private fun newKeyPair(): Pair<String /*privatePem*/, String /*publicPem*/> =
        RsaKeyGenerator.generateKeyPair(2048)

    @Test
    fun `entity toJWK exposes real n and e instead of placeholders`() {
        val (_, publicPem) = newKeyPair()
        val entity = ApplicationKeyEntity(
            id = 1L, uuid = "u1", appId = 10L, kid = kid,
            privateKeyEncrypted = "ignored", publicKey = publicPem,
            algorithm = "RS256", useStatus = "ACTIVE", priority = 100, keyType = "AUTO",
            rotationEnabled = 1, rotationPeriodDays = 30,
            activatedAt = Instant.now(), retiredAt = null, expiredAt = null,
            createdAt = Instant.now(), updatedAt = Instant.now(), deletedAt = null
        )

        val jwk = entity.toJWK()

        assertEquals("RSA", jwk.kty)
        assertEquals(kid, jwk.kid)
        assertEquals("sig", jwk.use)
        assertEquals("RS256", jwk.alg)
        assertNotEquals("base64url-encoded-modulus-placeholder", jwk.n, "n must not be placeholder")
        assertNotEquals("base64url-encoded-exponent-placeholder", jwk.e, "e must not be placeholder")
        assertTrue(jwk.n.length > 100, "n should be a base64url RSA-2048 modulus")
        assertTrue(jwk.e.isNotEmpty())
    }

    @Test
    fun `resp toJWK exposes real n and e`() {
        val (_, publicPem) = newKeyPair()
        val resp = ApplicationKeyResp(
            id = "u1", internalId = 1L, internalAppId = 10L, kid = kid,
            publicKey = publicPem, algorithm = "RS256"
        )

        val jwk = resp.toJWK()

        assertEquals(kid, jwk.kid)
        assertEquals("RS256", jwk.alg)
        assertNotEquals("base64url-encoded-modulus-placeholder", jwk.n)
        assertNotEquals("base64url-encoded-exponent-placeholder", jwk.e)
    }

    @Test
    fun `sign-with-private-key then verify-with-jwks-public-key succeeds`() {
        // 1. 生成真实密钥对
        val (privatePem, publicPem) = newKeyPair()
        val privateKey = RsaKeyGenerator.parsePrivateKey(privatePem) as java.security.interfaces.RSAPrivateKey

        // 2. 用私钥签发一个真实 JWT（模拟 IdP 颁发 access_token）
        val signedJwt = SignedJWT(
            JWSHeader.Builder(JWSAlgorithm.RS256).keyID(kid).build(),
            JWTClaimsSet.Builder()
                .issuer("https://iam.example.com")
                .subject("user-42")
                .audience("higress-client")
                .jwtID("jti-1")
                .issueTime(java.util.Date())
                .expirationTime(java.util.Date(System.currentTimeMillis() + 3_600_000))
                .claim("tenant_id", "tenant-7")
                .claim("space_id", "space-9")
                .build()
        )
        signedJwt.sign(RSASSASigner(privateKey))

        // 3. 走对外 JWKS 端点的转换逻辑拿到公钥参数
        val params = JwkConverter.toPublicJwkParams(publicPem, kid, "RS256")

        // 4. 用 JWKS 暴露的公钥（n/e）重建 RSAPublicKey 并离线验签
        val publicKeyFromJwks = publicKeyFromJwkParams(params)
        val verifier = RSASSAVerifier(publicKeyFromJwks)
        assertTrue(signedJwt.verify(verifier), "JWT signed by IdP must verify against JWKS public key")
        assertEquals("user-42", signedJwt.jwtClaimsSet.subject)
        assertEquals("tenant-7", signedJwt.jwtClaimsSet.getClaim("tenant_id"))
    }

    @Test
    fun `JwkConverter n and e match nimbus native RSAKey encoding`() {
        // 这是互操作性的关键：保证我们的 n/e 与 nimbus 标准库逐字节一致，
        // 避免高位前导零导致的验签失败。
        val (_, publicPem) = newKeyPair()
        val params = JwkConverter.toPublicJwkParams(publicPem, kid, "RS256")

        val nativeRsaKey = RSAKey.Builder(
            RsaKeyGenerator.parsePublicKey(publicPem) as RSAPublicKey
        ).keyID(kid).algorithm(JWSAlgorithm.RS256).build()

        assertEquals(nativeRsaKey.modulus.toString(), params.n, "n must match nimbus encoding exactly")
        assertEquals(nativeRsaKey.publicExponent.toString(), params.e, "e must match nimbus encoding exactly")
    }

    @Test
    fun `JwkConverter output is a valid standard JWK json object`() {
        val (_, publicPem) = newKeyPair()
        val params = JwkConverter.toPublicJwkParams(publicPem, kid, "RS256")

        val json = JSONObject(
            mapOf(
                "kty" to params.kty, "kid" to params.kid, "use" to params.use,
                "alg" to params.alg, "n" to params.n, "e" to params.e
            )
        )

        // 用 nimbus 解析回 RSAKey，验证格式被标准库接受
        val parsed = RSAKey.parse(json)
        assertNotNull(parsed)
        assertEquals(kid, parsed.keyID)
    }

    /**
     * 从 JWK 参数（n/e）重建 RSAPublicKey，模拟 Higress / 任意 OIDC 客户端的离线验签过程。
     */
    private fun publicKeyFromJwkParams(params: JwkConverter.JwkParams): RSAPublicKey {
        val n = java.math.BigInteger(1, java.util.Base64.getUrlDecoder().decode(params.n))
        val e = java.math.BigInteger(1, java.util.Base64.getUrlDecoder().decode(params.e))
        val spec = java.security.spec.RSAPublicKeySpec(n, e)
        return java.security.KeyFactory.getInstance("RSA").generatePublic(spec) as RSAPublicKey
    }
}
