package net.uiam.server.e2e.support

import tools.jackson.databind.JsonNode
import tools.jackson.databind.ObjectMapper
import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.PublicKey
import java.security.Signature
import java.security.spec.RSAPublicKeySpec
import java.util.Base64

/**
 * E2E JWT 解析辅助（spec D7，纯 JDK Base64Url + Jackson 3，不引入额外 JWT 库）。
 */
class E2eJwt(
    private val mapper: ObjectMapper = ObjectMapper(),
) {

    fun header(token: String): JsonNode = decodeSegment(token, index = 0, label = "header")

    fun decode(token: String): JsonNode = decodeSegment(token, index = 1, label = "payload")

    /**
     * RS256 验签：header `alg` 必须为 RS256，按 `kid` 取 JWKS 中的 RSA 公钥
     * （`n`/`e` 为 base64url，RFC 7517），JDK `Signature("SHA256withRSA")` 验证
     * `header.payload` 签名。
     *
     * 任何验证失败——token 非 3 段/段解码失败、alg 非法或非字符串、kid 缺失/非字符串、
     * JWKS 无对应 RSA key、key 字段（kid/kty/n/e）非字符串或非法、签名长度/内容不符
     * ——一律返回 `false` 而非抛异常，保证负例调用方 `assertFalse(verifyRs256(...))` 可直接使用；
     * 结构性正例断言（alg/kid 形态）由场景类承担。字段访问一律走 `stringValue(null)`
     * 守卫（非字符串节点返回 null 而非抛 JsonNodeException）。
     */
    fun verifyRs256(token: String, jwks: JsonNode): Boolean {
        val parts = token.split(".")
        if (parts.size != 3) return false
        val header = runCatching { decodeSegment(token, index = 0, label = "header") }.getOrNull() ?: return false
        if (header.get("alg")?.stringValue(null) != "RS256") return false
        val kid = header.get("kid")?.stringValue(null) ?: return false
        if (kid.isBlank()) return false
        val publicKey = rsaPublicKey(jwks, kid) ?: return false
        val signature = runCatching { Base64.getUrlDecoder().decode(parts[2]) }.getOrNull() ?: return false
        return runCatching {
            val verifier = Signature.getInstance("SHA256withRSA")
            verifier.initVerify(publicKey)
            verifier.update("${parts[0]}.${parts[1]}".toByteArray(StandardCharsets.US_ASCII))
            verifier.verify(signature)
        }.getOrDefault(false)
    }

    private fun rsaPublicKey(jwks: JsonNode, kid: String): PublicKey? {
        val keys = jwks.get("keys") ?: return null
        for (key in keys) {
            if (key.get("kid")?.stringValue(null) != kid) continue
            if (key.get("kty")?.stringValue(null) != "RSA") continue
            val n = key.get("n")?.stringValue(null) ?: return null
            val e = key.get("e")?.stringValue(null) ?: return null
            return runCatching {
                val modulus = BigInteger(1, Base64.getUrlDecoder().decode(n))
                val exponent = BigInteger(1, Base64.getUrlDecoder().decode(e))
                KeyFactory.getInstance("RSA").generatePublic(RSAPublicKeySpec(modulus, exponent))
            }.getOrNull()
        }
        return null
    }

    private fun decodeSegment(token: String, index: Int, label: String): JsonNode {
        val parts = token.split(".")
        require(parts.size == 3) { "非法 JWT（期望 3 段，实际 ${parts.size} 段）" }
        val decoded = Base64.getUrlDecoder().decode(parts[index])
        val jsonText = String(decoded, StandardCharsets.UTF_8)
        return runCatching { mapper.readTree(jsonText) }
            .getOrElse { ex -> throw IllegalArgumentException("JWT $label 解析失败: $jsonText", ex) }
    }
}
