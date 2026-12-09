package net.uiam.server.e2e.support

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.time.Instant
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * 测试侧 RFC 6238 TOTP 码生成器（S5 专用，纯 JDK：`javax.crypto.Mac` HmacSHA1 +
 * 自实现 RFC 4648 base32 解码，零第三方依赖）。
 *
 * 定位：在 E2E 里扮演验证器 App（Google Authenticator 同款参数）——HMAC-SHA1、
 * 30 秒步长、6 位码、RFC 4226 动态截断。与产品侧
 * `net.uiam.authn.util.TotpUtil` 是互为镜像的两套实现（测试侧只生成、
 * 产品侧负责校验），二者一致性由 RFC 官方向量（见 [TotpUtilTest]）与 S5 真实
 * 登录链路共同背书，测试侧不 import 产品内部类。
 */
object TotpUtil {

    private const val TIME_STEP_SECONDS = 30L
    private const val CODE_DIGITS = 6
    private const val CODE_MODULUS = 1_000_000
    private const val BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

    /**
     * 由 base32 secret 与时刻生成其所在 30 秒步长的 6 位 TOTP 码（前导零保留）。
     *
     * @param base32Secret RFC 4648 base32 密钥（容忍小写 / 空白 / `=` 填充）
     * @param instant 计码时刻，默认当前时间；传入固定时刻可得确定性码（RFC 向量 / 测试）
     * @throws IllegalArgumentException base32 非法字符或非法长度
     */
    fun code(base32Secret: String, instant: Instant = Instant.now()): String {
        val key = base32Decode(base32Secret)
        val counter = instant.epochSecond / TIME_STEP_SECONDS
        val mac = Mac.getInstance("HmacSHA1")
        mac.init(SecretKeySpec(key, "HmacSHA1"))
        val digest = mac.doFinal(ByteBuffer.allocate(8).putLong(counter).array())

        // RFC 4226 §5.3 动态截断：末字节低 4 位为偏移，取 4 字节大端、清最高符号位
        val offset = (digest[digest.size - 1].toInt() and 0x0F)
        val binary = ((digest[offset].toInt() and 0x7F) shl 24) or
            ((digest[offset + 1].toInt() and 0xFF) shl 16) or
            ((digest[offset + 2].toInt() and 0xFF) shl 8) or
            (digest[offset + 3].toInt() and 0xFF)
        return "%0${CODE_DIGITS}d".format(binary % CODE_MODULUS)
    }

    /**
     * RFC 4648 base32 解码（字母表 A-Z2-7）。容忍大小写、任意空白与 `=` 填充；
     * 非法字符或非法长度（余 1/3/6）抛 [IllegalArgumentException]。
     */
    fun base32Decode(s: String): ByteArray {
        val normalized = s.filter { !it.isWhitespace() && it != '=' }.uppercase()
        if (normalized.isEmpty()) {
            throw IllegalArgumentException("base32 密钥为空")
        }
        when (normalized.length % 8) {
            1, 3, 6 -> throw IllegalArgumentException("base32 长度非法: ${normalized.length}")
        }
        var buffer = 0
        var bits = 0
        val out = ByteArrayOutputStream()
        for (c in normalized) {
            val value = BASE32_ALPHABET.indexOf(c)
            if (value < 0) {
                throw IllegalArgumentException("base32 非法字符: $c")
            }
            buffer = (buffer shl 5) or value
            bits += 5
            if (bits >= 8) {
                out.write((buffer ushr (bits - 8)) and 0xFF)
                bits -= 8
            }
        }
        return out.toByteArray()
    }
}
