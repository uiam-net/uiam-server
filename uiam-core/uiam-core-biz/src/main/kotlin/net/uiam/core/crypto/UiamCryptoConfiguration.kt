package net.uiam.core.crypto

import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import java.security.MessageDigest
import java.util.Base64

/**
 * UIAM 等保 P2 加密层装配（2026-10-17）。
 *
 * 密钥经环境变量注入（{@code UIAM_CRYPTO_MASTER_KEY} / {@code UIAM_CRYPTO_BLIND_INDEX_KEY}，
 * relaxed binding 落到 {@code uiam.crypto.*}，明文永不进 yml）。装配守卫 uiam 口径——
 * <b>缺失/非法/两钥同值即拒绝启动</b>（等保 P2 方案 §二）：权威侧是密文化的最后一块拼图，
 * 静默降级（明文直通/同值 pepper）等于密文化形同虚设，故启动期 fail-fast，不留逃生开关。
 *
 * 两钥均已配置时经 [MessageDigest.isEqual]（恒定时间）比对同值。装配成功即
 * [UiamCryptoHolder.set]——静态面（RSQL adapter）经 holder 取用。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
@Configuration
class UiamCryptoConfiguration {

    @Bean
    fun uiamCryptoService(properties: UiamCryptoProperties): UiamCryptoService {
        val masterKey = decode(properties.masterKey)
            ?: throw IllegalStateException(MASTER_KEY_INVALID_MESSAGE)
        val blindIndexKey = decode(properties.blindIndexKey)
            ?: throw IllegalStateException(BLIND_INDEX_KEY_INVALID_MESSAGE)
        if (MessageDigest.isEqual(masterKey, blindIndexKey)) {
            throw IllegalStateException(SAME_KEY_INVALID_MESSAGE)
        }
        val service = UiamCryptoService(masterKey, blindIndexKey)
        UiamCryptoHolder.set(service)
        return service
    }

    companion object {
        /** 冻结的 fail-fast 文案：主密钥未配置/非法，含配置方法与环境变量名。 */
        const val MASTER_KEY_INVALID_MESSAGE: String =
            "UIAM 加密主密钥未配置或非法。请设置环境变量 UIAM_CRYPTO_MASTER_KEY 为 Base64 编码的 32 字节 " +
                "AES-256 密钥（生成：openssl rand -base64 32），配置后重启进程。" +
                "密钥经环境变量注入，禁止写入任何 yml/properties。"

        /** 冻结的 fail-fast 文案：盲索引 pepper 未配置/非法，同上。 */
        const val BLIND_INDEX_KEY_INVALID_MESSAGE: String =
            "UIAM 盲索引密钥未配置或非法。请设置环境变量 UIAM_CRYPTO_BLIND_INDEX_KEY 为 Base64 编码的 32 字节 " +
                "HMAC 密钥（生成：openssl rand -base64 32），配置后重启进程。" +
                "密钥经环境变量注入，禁止写入任何 yml/properties。"

        /** 冻结的 fail-fast 文案：pepper 误配成与主密钥同值——密钥分离性（泄露面隔离）静默失效，拒绝启动。 */
        const val SAME_KEY_INVALID_MESSAGE: String =
            "UIAM_CRYPTO_BLIND_INDEX_KEY 与 UIAM_CRYPTO_MASTER_KEY 配置为同一值：" +
                "盲索引 pepper 必须独立于加密主密钥（两钥泄露面不同，分离使轮换互不牵连）。" +
                "请为盲索引单独生成 32 字节密钥（openssl rand -base64 32）后重启进程。"

        /** 空白/非法 Base64 均视为未配置。 */
        private fun decode(raw: String): ByteArray? {
            if (raw.isBlank()) return null
            val decoded = try {
                Base64.getDecoder().decode(raw.trim())
            } catch (_: IllegalArgumentException) {
                return null
            }
            return decoded.takeIf { it.size == KEY_LENGTH_BYTES }
        }

        private const val KEY_LENGTH_BYTES = 32
    }
}
