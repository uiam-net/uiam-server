package net.uiam.server.e2e.support

import java.time.Instant
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * 测试侧 RFC 6238 TOTP 生成器单测（纯 JDK，无 Spring 上下文）。
 *
 * 向量取自 RFC 6238 Appendix B（SHA1，secret 为 ASCII "12345678901234567890" 的 base32
 * "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"）。RFC 给出的是 8 位码；6 位码 = 同一 31-bit
 * 截断值 mod 10^6（前导零保留），即 8 位十进制串的末 6 位。
 */
class TotpUtilTest {

    @Test
    fun `rfc6238 sha1 vector at epoch 59`() =
        assertEquals("287082", TotpUtil.code("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", Instant.ofEpochSecond(59)))

    @Test
    fun `rfc6238 sha1 vector at epoch 1111111109 keeps leading zero`() =
        assertEquals("081804", TotpUtil.code("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", Instant.ofEpochSecond(1111111109)))

    @Test
    fun `rfc6238 sha1 vector at epoch 1234567890 keeps leading zeros`() =
        assertEquals("005924", TotpUtil.code("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", Instant.ofEpochSecond(1234567890)))

    @Test
    fun `code is stable within the same 30s step`() {
        val instant = Instant.ofEpochSecond(2_000_000_010)
        assertEquals(
            TotpUtil.code("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", instant),
            TotpUtil.code("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", instant.plusSeconds(29)),
            "同一 30 秒步长内两个时刻应产出相同 6 位码",
        )
    }

    @Test
    fun `base32 decode tolerates lowercase whitespace and padding`() {
        val canonical = TotpUtil.base32Decode("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
        assertEquals(canonical.toList(), TotpUtil.base32Decode("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".lowercase()).toList())
        assertEquals(canonical.toList(), TotpUtil.base32Decode("GEZD GNBV GY3T QOJQ GEZD GNBV GY3T QOJQ").toList())
        assertEquals(canonical.toList(), TotpUtil.base32Decode("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ====").toList())
    }

    @Test
    fun `base32 decode round trips arbitrary bytes`() {
        val bytes = byteArrayOf(0, 1, 2, (-6).toByte(), (-5).toByte(), (-2).toByte(), (-1).toByte(), 7)
        assertEquals(bytes.toList(), TotpUtil.base32Decode(Base32.encodeForTest(bytes)).toList())
    }

    @Test
    fun `base32 decode rejects invalid characters and illegal lengths`() {
        val badChar1 = assertFailsWith<IllegalArgumentException> { TotpUtil.base32Decode("GEZDGNB1") }
        assertTrue(badChar1.message?.contains("非法字符") == true, "应命中非法字符分支而非长度分支: ${badChar1.message}")
        val badChar8 = assertFailsWith<IllegalArgumentException> { TotpUtil.base32Decode("GEZDGNB8") }
        assertTrue(badChar8.message?.contains("非法字符") == true, "应命中非法字符分支而非长度分支: ${badChar8.message}")
        val badLen = assertFailsWith<IllegalArgumentException> { TotpUtil.base32Decode("A") }
        assertTrue(badLen.message?.contains("长度非法") == true, "应命中非法长度分支: ${badLen.message}")
        val empty = assertFailsWith<IllegalArgumentException> { TotpUtil.base32Decode("") }
        assertTrue(empty.message?.contains("为空") == true, "应命中空串分支: ${empty.message}")
    }

    /** 测试专用 base32 编码（仅用于 round-trip 断言，与产品实现无关） */
    private object Base32 {
        fun encodeForTest(bytes: ByteArray): String {
            val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
            var buffer = 0
            var bits = 0
            val out = StringBuilder()
            for (b in bytes) {
                buffer = (buffer shl 8) or (b.toInt() and 0xFF)
                bits += 8
                while (bits >= 5) {
                    out.append(alphabet[(buffer ushr (bits - 5)) and 0x1F])
                    bits -= 5
                }
            }
            if (bits > 0) {
                out.append(alphabet[(buffer shl (5 - bits)) and 0x1F])
            }
            return out.toString()
        }
    }
}
