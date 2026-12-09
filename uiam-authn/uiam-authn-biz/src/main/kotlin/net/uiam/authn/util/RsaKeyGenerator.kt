package net.uiam.authn.util

import java.security.KeyPairGenerator
import java.security.KeyFactory
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.util.*
import kotlin.math.abs

/**
 * RSA 密钥对生成器
 *
 * 功能：
 * - 生成 RSA-2048 或 RSA-4096 密钥对
 * - 导出 PEM 格式的公钥和私钥
 * - 生成 JWK (JSON Web Key) 格式的公钥
 */
object RsaKeyGenerator {

    /**
     * 生成新的 RSA 密钥对
     *
     * @param keySize 密钥大小（2048 或 4096）
     * @return Pair<privateKeyPem, publicKeyPem>
     */
    fun generateKeyPair(keySize: Int = 2048): Pair<String, String> {
        require(keySize == 2048 || keySize == 4096) {
            "Key size must be 2048 or 4096, but got $keySize"
        }

        // 1. 生成 RSA 密钥对
        val keyPairGenerator = KeyPairGenerator.getInstance("RSA")
        keyPairGenerator.initialize(keySize)
        val keyPair = keyPairGenerator.generateKeyPair()

        // 2. 导出为 PEM 格式
        val privateKeyPem = exportPrivateKeyToPem(keyPair.private.encoded)
        val publicKeyPem = exportPublicKeyToPem(keyPair.public.encoded)

        return Pair(privateKeyPem, publicKeyPem)
    }

    /**
     * 生成唯一的密钥 ID (kid)
     *
     * 格式：{appId}-{timestamp}-{random}
     *
     * @param appId 应用 ID
     * @return 密钥 ID
     */
    fun generateKid(appId: String): String {
        val timestamp = System.currentTimeMillis()
        val random = abs(Random().nextInt()).toString(16)
        return "$appId-$timestamp-$random"
    }

    /**
     * 将私钥导出为 PEM 格式（PKCS#8）
     *
     * @param encoded 私钥字节数组
     * @return PEM 格式的私钥字符串
     */
    private fun exportPrivateKeyToPem(encoded: ByteArray): String {
        val base64 = Base64.getEncoder().encodeToString(encoded)
        return buildString {
            appendLine("-----BEGIN PRIVATE KEY-----")
            base64.chunked(64).forEach { appendLine(it) }
            appendLine("-----END PRIVATE KEY-----")
        }
    }

    /**
     * 将公钥导出为 PEM 格式（X.509）
     *
     * @param encoded 公钥字节数组
     * @return PEM 格式的公钥字符串
     */
    private fun exportPublicKeyToPem(encoded: ByteArray): String {
        val base64 = Base64.getEncoder().encodeToString(encoded)
        return buildString {
            appendLine("-----BEGIN PUBLIC KEY-----")
            base64.chunked(64).forEach { appendLine(it) }
            appendLine("-----END PUBLIC KEY-----")
        }
    }

    /**
     * 从 PEM 格式解析公钥
     *
     * @param publicKeyPem PEM 格式的公钥
     * @return 公钥对象
     */
    fun parsePublicKey(publicKeyPem: String): java.security.PublicKey {
        // 移除 PEM 头尾和换行符
        val content = publicKeyPem
            .replace("-----BEGIN PUBLIC KEY-----", "")
            .replace("-----END PUBLIC KEY-----", "")
            .replace("\\s".toRegex(), "")

        val decoded = Base64.getDecoder().decode(content)
        val spec = X509EncodedKeySpec(decoded)
        val keyFactory = KeyFactory.getInstance("RSA")
        return keyFactory.generatePublic(spec)
    }

    /**
     * 从 PEM 格式解析私钥
     *
     * @param privateKeyPem PEM 格式的私钥
     * @return 私钥对象
     */
    fun parsePrivateKey(privateKeyPem: String): java.security.PrivateKey {
        // 移除 PEM 头尾和换行符
        val content = privateKeyPem
            .replace("-----BEGIN PRIVATE KEY-----", "")
            .replace("-----END PRIVATE KEY-----", "")
            .replace("\\s".toRegex(), "")

        val decoded = Base64.getDecoder().decode(content)
        val spec = PKCS8EncodedKeySpec(decoded)
        val keyFactory = KeyFactory.getInstance("RSA")
        return keyFactory.generatePrivate(spec)
    }
}
