package net.uiam.server.e2e.support

import org.junit.jupiter.api.Test
import tools.jackson.databind.ObjectMapper
import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.RSAPublicKey
import java.util.Base64
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * `E2eJwt.verifyRs256` 纯单元测试（无 Spring/网络）：纯 JDK `KeyPairGenerator("RSA")` 生成
 * 测试密钥对并自拼 JWT/JWKS，覆盖验签成功与各失败形态一律返回 `false` 的契约。
 */
class E2eJwtTest {

    private val jwt = E2eJwt()
    private val json = E2eJson(ObjectMapper())

    companion object {
        private const val DEFAULT_KID = "test-key"
        private const val DEFAULT_PAYLOAD = """{"sub":"e2e-user","iss":"http://localhost:8081"}"""

        private val keyPair: KeyPair =
            KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()

        private fun base64Url(bytes: ByteArray): String =
            Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

        /** JWKS `n`/`e` 采用 JWT 惯例：无符号大端最小字节（BigInteger.toByteArray 兼容）。 */
        private fun rsaComponent(value: BigInteger): String = base64Url(value.toByteArray())

        private fun jwks(kid: String? = DEFAULT_KID): String {
            val publicKey = keyPair.public as RSAPublicKey
            val kidJson = kid?.let { "\"kid\":\"$it\"," } ?: ""
            return """{"keys":[{"kty":"RSA","alg":"RS256","use":"sig",$kidJson""" +
                """"n":"${rsaComponent(publicKey.modulus)}","e":"${rsaComponent(publicKey.publicExponent)}"}]}"""
        }

        private fun rs256Token(
            alg: String = "RS256",
            kid: String? = DEFAULT_KID,
            payload: String = DEFAULT_PAYLOAD,
        ): String {
            val kidJson = kid?.let { ",\"kid\":\"$kid\"" } ?: ""
            return signedToken("""{"alg":"$alg"$kidJson}""", payload)
        }

        /** 自定义 header JSON 的签名 token（用于非字符串 alg/kid 等畸形头形态）。 */
        private fun signedToken(headerJson: String, payload: String = DEFAULT_PAYLOAD): String {
            val signingInput = base64Url(headerJson.toByteArray(StandardCharsets.UTF_8)) + "." +
                base64Url(payload.toByteArray(StandardCharsets.UTF_8))
            val signature = Signature.getInstance("SHA256withRSA").run {
                initSign(keyPair.private)
                update(signingInput.toByteArray(StandardCharsets.US_ASCII))
                sign()
            }
            return "$signingInput.${base64Url(signature)}"
        }
    }

    @Test
    fun `valid rs256 token verifies against matching jwks`() {
        assertTrue(jwt.verifyRs256(rs256Token(), json.parse(jwks())), "正确签名的 RS256 token 应验签通过")
    }

    @Test
    fun `tampered payload fails verification`() {
        val parts = rs256Token().split(".")
        val tampered = parts[0] + "." +
            base64Url("""{"sub":"attacker","iss":"http://localhost:8081"}""".toByteArray(StandardCharsets.UTF_8)) + "." +
            parts[2]
        assertFalse(jwt.verifyRs256(tampered, json.parse(jwks())), "payload 被篡改（保留原签名）应验签失败")
    }

    @Test
    fun `corrupted signature bytes fail verification`() {
        val parts = rs256Token().split(".")
        val signature = Base64.getUrlDecoder().decode(parts[2])
        signature[signature.size - 1] = (signature[signature.size - 1].toInt() xor 0x01).toByte()
        val corrupted = parts[0] + "." + parts[1] + "." + base64Url(signature)
        assertFalse(jwt.verifyRs256(corrupted, json.parse(jwks())), "签名字节被破坏（同长度）应验签失败")
    }

    @Test
    fun `wrong length signature fails verification`() {
        val parts = rs256Token().split(".")
        val truncated = parts[0] + "." + parts[1] + "." + base64Url(ByteArray(8))
        assertFalse(jwt.verifyRs256(truncated, json.parse(jwks())), "签名长度不符应验签失败")
    }

    @Test
    fun `wrong alg fails verification`() {
        assertFalse(jwt.verifyRs256(rs256Token(alg = "HS256"), json.parse(jwks())), "alg 非 RS256 应验签失败")
    }

    @Test
    fun `non-string alg fails verification`() {
        assertFalse(jwt.verifyRs256(signedToken("""{"alg":123,"kid":"$DEFAULT_KID"}"""), json.parse(jwks())),
            "alg 为非字符串节点（数字）应验签失败")
    }

    @Test
    fun `missing kid fails verification`() {
        assertFalse(jwt.verifyRs256(rs256Token(kid = null), json.parse(jwks())), "header 缺少 kid 应验签失败")
    }

    @Test
    fun `non-string kid fails verification`() {
        assertFalse(jwt.verifyRs256(signedToken("""{"alg":"RS256","kid":42}"""), json.parse(jwks())),
            "kid 为非字符串节点（数字）应验签失败")
    }

    @Test
    fun `non-string jwks n fails verification`() {
        val publicKey = keyPair.public as RSAPublicKey
        val jwksNumericN =
            """{"keys":[{"kty":"RSA","kid":"$DEFAULT_KID","alg":"RS256","n":123,"e":"${rsaComponent(publicKey.publicExponent)}"}]}"""
        assertFalse(jwt.verifyRs256(rs256Token(), json.parse(jwksNumericN)),
            "JWKS n 为非字符串节点（数字）应验签失败")
    }

    @Test
    fun `missing jwks e fails verification`() {
        val publicKey = keyPair.public as RSAPublicKey
        val jwksMissingE =
            """{"keys":[{"kty":"RSA","kid":"$DEFAULT_KID","alg":"RS256","n":"${rsaComponent(publicKey.modulus)}"}]}"""
        assertFalse(jwt.verifyRs256(rs256Token(), json.parse(jwksMissingE)),
            "JWKS 缺少 e 应验签失败")
    }

    @Test
    fun `unknown kid in jwks fails verification`() {
        assertFalse(jwt.verifyRs256(rs256Token(kid = DEFAULT_KID), json.parse(jwks(kid = "other-key"))),
            "JWKS 无对应 kid 的 RSA key 应验签失败")
    }

    @Test
    fun `malformed token fails verification`() {
        assertFalse(jwt.verifyRs256("not-a-jwt", json.parse(jwks())), "非 3 段 token 应验签失败")
        assertFalse(jwt.verifyRs256("a.b", json.parse(jwks())), "两段 token 应验签失败")
        val parts = rs256Token().split(".")
        assertFalse(
            jwt.verifyRs256("${parts[0]}.${parts[1]}.@@@", json.parse(jwks())),
            "签名段非 base64url 应验签失败",
        )
    }
}
