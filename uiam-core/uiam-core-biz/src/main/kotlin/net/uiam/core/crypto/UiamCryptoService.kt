package net.uiam.core.crypto

import tech.zhenbei.unilibs.common.crypto.AesGcmCredentialCipher
import tech.zhenbei.unilibs.common.crypto.HmacSha256BlindIndexCipher

/**
 * UIAM 等保 P2 加解密门面（2026-10-17）：手机号/邮箱 AES-256-GCM 密文（v1: 前缀）+ HMAC-SHA256 盲索引。
 *
 * 加密核心复用 unilibs-common `tech.zhenbei.unilibs.common.crypto`（与 等保 P2 同源同格式）：
 * - [encrypt]/[decrypt] → [AesGcmCredentialCipher]，密文 `v1:Base64(IV‖GCM-ct‖tag)`，
 *   同明文两次加密产物不同（随机 IV），密文列禁止任何 WHERE；
 * - [phoneIndex]/[emailIndex] → [HmacSha256BlindIndexCipher]，确定性单向 HMAC（小写 hex 64 字符），
 *   补上密文列失去的等值查询面；pepper 与主密钥独立（装配守卫强制不同值）。
 *
 * 归一（写读两侧同函数，保证 HMAC 键一致）：phone → E.164 规范形（去空白/连字符/括号、
 * 00 前缀换 +、裸中国手机号补 +86）；email → trim + 小写。语义镜像 unilibs
 * `IdentityValues.normalizePhone/normalizeEmail`（uiam 不依赖 unilibs-iam-facade，本地实现；
 * 与 资源方投影侧的归一结果逐字节一致——纯函数、幂等）。
 *
 * jOOQ 栈无 MyBatis TypeHandler——本服务只在仓储边界调用（IdentityRepository/MembershipRepository
 * 写前密文化 + 算盲索引、读后解密），domain entity 全程明文。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
class UiamCryptoService(masterKey: ByteArray, blindIndexKey: ByteArray) {

    private val cipher = AesGcmCredentialCipher(masterKey, UiamCryptoConfiguration.MASTER_KEY_INVALID_MESSAGE)
    private val blindIndex = HmacSha256BlindIndexCipher(blindIndexKey, UiamCryptoConfiguration.BLIND_INDEX_KEY_INVALID_MESSAGE)

    /** 明文 → 密文（v1: 前缀）。null → null；空串原样。 */
    fun encrypt(plaintext: String?): String? = cipher.encrypt(plaintext)

    /** 库值 → 明文。无 v1: 前缀的存量明文原样返回（读侧懒迁移兼容）。 */
    fun decrypt(stored: String?): String? = cipher.decrypt(stored)

    /** 手机号明文 → 盲索引（E.164 归一后 HMAC）。null/归一后空白 → null。 */
    fun phoneIndex(raw: String?): String? = blindIndex.index(normalizePhone(raw))

    /** 邮箱明文 → 盲索引（trim+小写归一后 HMAC）。null/归一后空白 → null。 */
    fun emailIndex(raw: String?): String? = blindIndex.index(normalizeEmail(raw))

    /**
     * 手机号 → E.164 规范形：去空白/连字符/括号，`00` 国际前缀换 `+`，裸 11 位中国手机号
     * （1[3-9] 开头）补缺省国家码 +86；其余裸号段无法判定国别，仅保留数字。null 安全、幂等。
     */
    fun normalizePhone(raw: String?): String? {
        if (raw == null) return null
        val cleaned = raw.replace(Regex("[\\s\\-()（）]"), "")
        if (cleaned.isEmpty()) return cleaned
        if (cleaned.startsWith("+")) return "+" + digits(cleaned.substring(1))
        if (cleaned.startsWith("00")) return "+" + digits(cleaned.substring(2))
        val digits = digits(cleaned)
        if (isCnMobileWithCountryCode(digits)) return "+$digits"
        if (isCnMobile(digits)) return "+$DEFAULT_COUNTRY_CODE$digits"
        return digits
    }

    /** 邮箱 → trim + 小写（RFC 5321 比对语义；不做 Gmail 点号/+tag 折叠）。null 安全、幂等。 */
    fun normalizeEmail(raw: String?): String? {
        if (raw == null) return null
        return raw.trim().lowercase(java.util.Locale.ROOT)
    }

    private fun digits(s: String): String = buildString(s.length) {
        for (c in s) if (c in '0'..'9') append(c)
    }

    private fun isCnMobileSecondDigit(c: Char): Boolean = c in '3'..'9'

    /** 裸 86 + 11 位中国手机号形态。 */
    private fun isCnMobileWithCountryCode(digits: String): Boolean =
        digits.length == 13 && digits.startsWith(DEFAULT_COUNTRY_CODE) &&
            digits[2] == '1' && isCnMobileSecondDigit(digits[3])

    /** 裸 11 位中国手机号形态。 */
    private fun isCnMobile(digits: String): Boolean =
        digits.length == 11 && digits[0] == '1' && isCnMobileSecondDigit(digits[1])

    companion object {
        private const val DEFAULT_COUNTRY_CODE = "86"
    }
}
