package net.uiam.authn.util

import com.nimbusds.jose.jwk.RSAKey
import java.security.KeyFactory
import java.security.interfaces.RSAPublicKey
import java.security.spec.X509EncodedKeySpec

/**
 * JWK 转换工具
 *
 * 负责把数据库里存储的 PEM 格式 RSA 公钥，转换为符合 RFC 7517 / RFC 7518 的 JWK 表示，
 * 供 [net.uiam.authn.controller.ApplicationJwksController] 这类对外 JWKS 端点使用。
 *
 * 设计要点：
 * - 直接复用 nimbus-jose-jwt 的 [RSAKey]，保证与 Spring Security、Higress、各类 OIDC 客户端
 *   完全互操作。手写 `Base64URL(BigInteger.toByteArray())` 容易在高位前导零上出错（JLS
 *   有符号表示 vs JWK 要求的 unsigned 大端），所以统一走标准库。
 * - JWKS 端点只对外暴露公钥，不包含任何私钥材料。
 *
 * @author UIAM Team
 */
object JwkConverter {

    /**
     * 把 PEM 格式的 RSA 公钥 + kid + 算法，转换为对外 JWKS 用的 JWK 公钥参数组。
     *
     * @param publicKeyPem PEM (X.509 SubjectPublicKeyInfo) 格式的 RSA 公钥
     * @param kid          密钥 ID
     * @param algorithm    签名算法，如 "RS256"
     * @return 包含 kty/kid/use/alg/n/e 的 JWK 参数；公钥解析失败时抛 [IllegalArgumentException]
     */
    fun toPublicJwkParams(
        publicKeyPem: String,
        kid: String,
        algorithm: String = "RS256"
    ): JwkParams {
        val publicKey = parsePublicKey(publicKeyPem)
        val rsaKey = RSAKey.Builder(publicKey)
            .keyID(kid)
            .algorithm(com.nimbusds.jose.JWSAlgorithm.parse(algorithm))
            .build()

        // RSAKey.toJSONString() 输出标准 JWK；取出 n/e 等字段统一为我们的 DTO。
        return JwkParams(
            kty = rsaKey.keyType.value,
            kid = rsaKey.keyID,
            use = "sig",
            alg = rsaKey.algorithm.name,
            n = rsaKey.modulus.toString(),
            e = rsaKey.publicExponent.toString()
        )
    }

    /**
     * JWK 公钥参数（与 [net.uiam.authn.controller.JWK] 字段对齐）。
     */
    data class JwkParams(
        val kty: String,
        val kid: String,
        val use: String,
        val alg: String,
        val n: String,
        val e: String
    )

    /**
     * 解析 PEM (X.509) 公钥。
     */
    private fun parsePublicKey(pem: String): RSAPublicKey {
        val content = pem
            .replace("-----BEGIN PUBLIC KEY-----", "")
            .replace("-----END PUBLIC KEY-----", "")
            .replace("\\s".toRegex(), "")

        val keyBytes = java.util.Base64.getDecoder().decode(content)
        val keySpec = X509EncodedKeySpec(keyBytes)
        val keyFactory = KeyFactory.getInstance("RSA")
        return keyFactory.generatePublic(keySpec) as RSAPublicKey
    }
}
