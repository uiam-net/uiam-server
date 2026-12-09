package net.uiam.authn.util

import java.nio.ByteBuffer
import java.security.SecureRandom
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * RFC 6238 TOTP (Time-Based One-Time Password) 工具类
 *
 * 兼容 Google Authenticator、Microsoft Authenticator、Authy 等主流验证器 App。
 *
 * 实现细节：
 * - 密钥格式：Base32 编码（RFC 4648）
 * - 算法：HMAC-SHA1（与 Google Authenticator 默认一致）
 * - 码长：6 位数字
 * - 时间步长：30 秒
 * - 容错窗口：前后各 1 个步长（共 90 秒容错）
 *
 * @author UIAM Team
 * @since 2026-04-10
 */
object TotpUtil {

    private const val BASE32_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    private val SECURE_RANDOM = SecureRandom()

    /**
     * 生成 Base32 编码的 TOTP 密钥
     *
     * @param numBytes 密钥字节数（默认 20 字节 = 160 bit，与 Google Authenticator 一致）
     * @return Base32 编码的密钥字符串
     */
    fun generateSecret(numBytes: Int = 20): String {
        val bytes = ByteArray(numBytes)
        SECURE_RANDOM.nextBytes(bytes)
        return base32Encode(bytes)
    }

    /**
     * 验证 TOTP 码
     *
     * @param secret Base32 编码的密钥
     * @param code 用户输入的 6 位验证码
     * @param timeStepSeconds 时间步长（秒）
     * @param allowedWindow 允许的时间窗口（前后各 N 个步长）
     * @param algorithm HMAC 算法
     * @return 是否验证通过
     */
    fun verifyCode(
        secret: String,
        code: String,
        timeStepSeconds: Int = 30,
        allowedWindow: Int = 1,
        algorithm: String = "HmacSHA1",
    ): Boolean {
        if (code.length != 6 || !code.all { it.isDigit() }) {
            return false
        }

        val secretBytes = base32Decode(secret)
        val currentTimeStep = currentTimeStep(timeStepSeconds)
        val inputCode = code.toLong()

        // 在允许的时间窗口内检查（防止时钟偏差）
        for (offset in -allowedWindow..allowedWindow) {
            val step = currentTimeStep + offset
            val expectedCode = generateTotpCode(secretBytes, step, algorithm)
            if (expectedCode == inputCode) {
                return true
            }
        }

        return false
    }

    /**
     * 生成当前时刻的 TOTP 码（用于测试）
     */
    fun generateCurrentCode(
        secret: String,
        timeStepSeconds: Int = 30,
        algorithm: String = "HmacSHA1",
    ): Long {
        val secretBytes = base32Decode(secret)
        return generateTotpCode(secretBytes, currentTimeStep(timeStepSeconds), algorithm)
    }

    /**
     * 获取当前时间步长
     */
    private fun currentTimeStep(timeStepSeconds: Int): Long {
        return System.currentTimeMillis() / 1000 / timeStepSeconds
    }

    /**
     * 根据 RFC 6238 生成 TOTP 码
     */
    private fun generateTotpCode(key: ByteArray, timeStep: Long, algorithm: String): Long {
        // 将时间步长转为 8 字节大端序
        val timeBytes = ByteBuffer.allocate(8).putLong(timeStep).array()

        // HMAC-SHA1 运算
        val mac = Mac.getInstance(algorithm)
        mac.init(SecretKeySpec(key, algorithm))
        val hash = mac.doFinal(timeBytes)

        // Dynamic truncation（RFC 4226）
        val offset = hash.last().toInt() and 0x0F
        val binary = ((hash[offset].toInt() and 0x7F) shl 24) or
            ((hash[offset + 1].toInt() and 0xFF) shl 16) or
            ((hash[offset + 2].toInt() and 0xFF) shl 8) or
            (hash[offset + 3].toInt() and 0xFF)

        // 取 6 位数字
        return binary.toLong() % 1_000_000
    }

    /**
     * Base32 编码
     */
    private fun base32Encode(data: ByteArray): String {
        val result = StringBuilder()
        var buffer = 0
        var bitsRemaining = 0

        for (byte in data) {
            buffer = (buffer shl 8) or (byte.toInt() and 0xFF)
            bitsRemaining += 8

            while (bitsRemaining >= 5) {
                bitsRemaining -= 5
                val index = (buffer shr bitsRemaining) and 0x1F
                result.append(BASE32_CHARS[index])
            }
        }

        if (bitsRemaining > 0) {
            val index = (buffer shl (5 - bitsRemaining)) and 0x1F
            result.append(BASE32_CHARS[index])
        }

        return result.toString()
    }

    /**
     * Base32 解码
     */
    private fun base32Decode(data: String): ByteArray {
        val sanitized = data.uppercase().replace("=", "").replace(" ", "")
        val result = mutableListOf<Byte>()
        var buffer = 0
        var bitsRemaining = 0

        for (char in sanitized) {
            val value = BASE32_CHARS.indexOf(char)
            if (value < 0) continue

            buffer = (buffer shl 5) or value
            bitsRemaining += 5

            if (bitsRemaining >= 8) {
                bitsRemaining -= 8
                result.add(((buffer shr bitsRemaining) and 0xFF).toByte())
            }
        }

        return result.toByteArray()
    }
}
