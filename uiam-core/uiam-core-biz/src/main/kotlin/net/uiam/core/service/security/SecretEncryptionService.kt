package net.uiam.core.service.security

import org.slf4j.LoggerFactory
import org.springframework.core.env.Environment
import org.springframework.stereotype.Service
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * 敏感字段静态加密服务（integration-scenarios 080）。
 *
 * AES-256-GCM 信封加密，对称主密钥来自环境变量 `UIAM_MASTER_KEY`（任意长度口令，
 * 经 SHA-256 派生 256-bit 密钥）。密文格式 `enc:v1:<base64url(iv(12B) || ct||tag)>`，
 * keyVersion 段为后续主密钥轮换（读旧写新）预留。
 *
 * 启动策略：
 * - `prod` profile 下未提供 `UIAM_MASTER_KEY` → 启动失败（fail-fast，信任根不能裸奔）；
 * - 非 prod（dev/test 等）缺失 → 派生开发兜底密钥并 WARN（不阻断本地/CI 启动）。
 *
 * 读取侧统一走 [decryptIfEncrypted]：存量明文原样返回（兼容未迁移数据），
 * 首次轮换/重写时自然收敛为密文。
 *
 * @author UIAM Team
 */
@Service
open class SecretEncryptionService(
    environment: Environment
) {

    private val log = LoggerFactory.getLogger(SecretEncryptionService::class.java)

    companion object {
        /** 密文前缀（含版本段），非此前缀的值视为存量明文 */
        const val CIPHERTEXT_PREFIX = "enc:v1:"

        private const val MASTER_KEY_ENV = "UIAM_MASTER_KEY"
        private const val GCM_IV_BYTES = 12
        private const val GCM_TAG_BITS = 128
        private const val KEY_BITS = 256

        /** 非 prod 缺主密钥时的开发兜底口令——仅保证可启动，不提供任何保密性 */
        private const val DEV_FALLBACK_PASSPHRASE = "uiam-dev-only-insecure-master-key"
    }

    private val secretKey: SecretKeySpec
    private val secureRandom = SecureRandom()

    init {
        val passphrase = System.getenv(MASTER_KEY_ENV)
            ?: System.getProperty(MASTER_KEY_ENV)
        val isProd = environment.activeProfiles.any { it.equals("prod", ignoreCase = true) }

        if (passphrase.isNullOrBlank()) {
            if (isProd) {
                throw IllegalStateException(
                    "Missing required environment variable $MASTER_KEY_ENV: " +
                        "敏感字段加密服务在 prod profile 下必须显式提供主密钥"
                )
            }
            log.warn(
                "$MASTER_KEY_ENV 未设置，使用开发兜底密钥（仅限非 prod 环境；" +
                    "生产环境必须通过环境变量注入主密钥）"
            )
        }

        val material = (passphrase ?: DEV_FALLBACK_PASSPHRASE).toByteArray(Charsets.UTF_8)
        val derived = MessageDigest.getInstance("SHA-256").digest(material)
        require(derived.size * 8 == KEY_BITS) { "主密钥派生长度异常" }
        secretKey = SecretKeySpec(derived, "AES")
    }

    /** 是否已是本服务密文格式 */
    open fun isEncrypted(value: String?): Boolean =
        value != null && value.startsWith(CIPHERTEXT_PREFIX)

    /**
     * 加密明文。返回 `enc:v1:...` 密文（随机 IV，同明文每次密文不同）。
     */
    open fun encrypt(plaintext: String): String {
        val iv = ByteArray(GCM_IV_BYTES)
        secureRandom.nextBytes(iv)

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, secretKey, GCMParameterSpec(GCM_TAG_BITS, iv))
        val ciphertext = cipher.doFinal(plaintext.toByteArray(Charsets.UTF_8))

        val combined = iv + ciphertext
        return CIPHERTEXT_PREFIX + java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(combined)
    }

    /**
     * 解密 [encrypt] 产生的密文。密钥不符/密文损坏抛 [IllegalArgumentException]
     * （GCM 自带完整性校验）。
     */
    open fun decrypt(value: String): String {
        require(value.startsWith(CIPHERTEXT_PREFIX)) { "非本服务密文格式: ${value.take(8)}..." }
        val combined = try {
            java.util.Base64.getUrlDecoder().decode(value.removePrefix(CIPHERTEXT_PREFIX))
        } catch (e: IllegalArgumentException) {
            throw IllegalArgumentException("密文 base64 解码失败", e)
        }
        require(combined.size > GCM_IV_BYTES) { "密文长度不足" }

        val iv = combined.copyOfRange(0, GCM_IV_BYTES)
        val ciphertext = combined.copyOfRange(GCM_IV_BYTES, combined.size)

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(GCM_TAG_BITS, iv))
        val plain = try {
            cipher.doFinal(ciphertext)
        } catch (e: java.security.GeneralSecurityException) {
            // GCM 完整性校验失败（密钥不符/密文被改）→ 统一契约：IllegalArgumentException
            throw IllegalArgumentException("密文解密失败（密钥不符或已损坏）", e)
        }
        return String(plain, Charsets.UTF_8)
    }

    /**
     * 读取侧统一入口：密文则解密，存量明文原样返回，null 透传。
     * 写入侧始终存 [encrypt] 结果；随着数据被重写（轮换/重置），明文存量自然消亡。
     */
    open fun decryptIfEncrypted(value: String?): String? {
        if (value == null) return null
        if (!isEncrypted(value)) return value
        return decrypt(value)
    }
}
