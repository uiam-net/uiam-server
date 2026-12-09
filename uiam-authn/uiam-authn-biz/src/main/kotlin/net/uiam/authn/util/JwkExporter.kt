package net.uiam.authn.util

import tools.jackson.databind.json.JsonMapper
import java.security.interfaces.RSAPublicKey
import java.util.*

/**
 * JWK (JSON Web Key) 导出工具
 *
 * 功能：
 * - 将 RSA 公钥导出为 JWK 格式
 * - 生成符合 RFC 7517 标准的 JWK
 */
object JwkExporter {

    private val mapper = JsonMapper.builder().findAndAddModules().build()

    /**
     * JWK 表示类
     *
     * @property kty 密钥类型（RSA）
     * @property kid 密钥 ID
     * @property use 密钥用途（sig - 签名）
     * @property alg 算法（RS256）
     * @property n RSA 模数（Base64URL 编码）
     * @property e RSA 公钥指数（Base64URL 编码）
     */
    data class Jwk(
        val kty: String,
        val kid: String,
        val use: String,
        val alg: String,
        val n: String,
        val e: String
    )

    /**
     * 将 RSA 公钥导出为 JWK 格式
     *
     * @param publicKey RSA 公钥对象
     * @param kid 密钥 ID
     * @param algorithm 算法（默认 RS256）
     * @return JWK JSON 字符串
     */
    fun exportToJwk(publicKey: RSAPublicKey, kid: String, algorithm: String = "RS256"): String {
        val jwk = Jwk(
            kty = "RSA",
            kid = kid,
            use = "sig",
            alg = algorithm,
            n = base64UrlEncode(publicKey.modulus.toByteArray()),
            e = base64UrlEncode(publicKey.publicExponent.toByteArray())
        )

        return mapper.writeValueAsString(jwk)
    }

    /**
     * 从 PEM 格式的公钥导出 JWK
     *
     * @param publicKeyPem PEM 格式的公钥
     * @param kid 密钥 ID
     * @param algorithm 算法（默认 RS256）
     * @return JWK JSON 字符串
     */
    fun exportPemToJwk(publicKeyPem: String, kid: String, algorithm: String = "RS256"): String {
        val publicKey = RsaKeyGenerator.parsePublicKey(publicKeyPem) as RSAPublicKey
        return exportToJwk(publicKey, kid, algorithm)
    }

    /**
     * Base64URL 编码（无填充，URL 安全）
     *
     * @param input 字节数组
     * @return Base64URL 编码字符串
     */
    private fun base64UrlEncode(input: ByteArray): String {
        return Base64.getUrlEncoder()
            .withoutPadding()
            .encodeToString(input)
    }

    /**
     * 从 JWK JSON 解析为 JWK 对象
     *
     * @param jwkJson JWK JSON 字符串
     * @return Jwk 对象
     */
    fun parseJwk(jwkJson: String): Jwk {
        return mapper.readValue(jwkJson, Jwk::class.java)
    }
}
