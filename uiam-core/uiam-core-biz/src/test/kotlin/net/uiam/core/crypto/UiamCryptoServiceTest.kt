package net.uiam.core.crypto

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * [UiamCryptoService] 单测：AES-256-GCM 加解密往返、归一函数、盲索引确定性。
 *
 * 密钥为固定测试值（[TestUiamCryptoKeys]），断言不依赖任何随机性——
 * 除「同明文两次加密产物不同」（随机 IV 语义本身）外全部确定性。
 */
class UiamCryptoServiceTest {

    private val crypto = TestUiamCryptoKeys.service()

    // ================================ 加解密往返 ================================

    @Test
    fun `encrypt decrypt roundtrip restores plaintext`() {
        for (plain in listOf("13800000000", "+8613800000000", "Alice@X.com", "中文值😊", "x")) {
            assertEquals(plain, crypto.decrypt(crypto.encrypt(plain)))
        }
    }

    @Test
    fun `encrypt null passes through and empty string stays empty`() {
        assertNull(crypto.encrypt(null))
        assertEquals("", crypto.encrypt(""))
        assertNull(crypto.decrypt(null))
        assertEquals("", crypto.decrypt(""))
    }

    @Test
    fun `same plaintext encrypts to different ciphertexts`() {
        // AES-GCM 随机 IV：密文不可等值比较的根据（下游禁 eq 的原因）
        val c1 = crypto.encrypt("13800000000")!!
        val c2 = crypto.encrypt("13800000000")!!
        assertNotEquals(c1, c2)
        assertTrue(c1.startsWith("v1:"))
        assertTrue(c2.startsWith("v1:"))
    }

    @Test
    fun `decrypt legacy plaintext passes through`() {
        // 无 v1: 前缀 = 存量明文，读侧懒迁移兼容（通用形态语义）
        assertEquals("13800000000", crypto.decrypt("13800000000"))
    }

    // ================================ 归一 ================================

    @Test
    fun `normalizePhone applies e164 canonical form`() {
        assertEquals("+8613800000000", crypto.normalizePhone("13800000000"))
        assertEquals("+8613800000000", crypto.normalizePhone("138-0000-0000"))
        assertEquals("+8613800000000", crypto.normalizePhone("+8613800000000"))
        assertEquals("+8613800000000", crypto.normalizePhone("8613800000000"))
        assertEquals("+4412345678901", crypto.normalizePhone("004412345678901"))
        // 幂等
        assertEquals("+8613800000000", crypto.normalizePhone("+8613800000000"))
        // 非 CN 裸号段无法判定国别 → 仅保留数字
        assertEquals("51234567", crypto.normalizePhone("5123 4567"))
        assertNull(crypto.normalizePhone(null))
    }

    @Test
    fun `normalizeEmail trims and lowercases`() {
        assertEquals("alice@x.com", crypto.normalizeEmail("  Alice@X.COM "))
        // 幂等；null 安全
        assertEquals("alice@x.com", crypto.normalizeEmail("alice@x.com"))
        assertNull(crypto.normalizeEmail(null))
    }

    // ================================ 盲索引 ================================

    @Test
    fun `blind index is deterministic lowercase hex of width 64`() {
        val i1 = crypto.phoneIndex("13800000000")!!
        val i2 = crypto.phoneIndex("13800000000")!!
        assertEquals(i1, i2)
        assertEquals(64, i1.length)
        assertTrue(i1.all { it in '0'..'9' || it in 'a'..'f' })
    }

    @Test
    fun `blind index applies normalization so aliases collide`() {
        // 归一后同形 → 同索引：写读两侧同函数的意义所在
        assertEquals(
            crypto.phoneIndex("13800000000"),
            crypto.phoneIndex("+86 138-0000-0000"),
        )
        assertEquals(
            crypto.emailIndex("  Alice@X.COM "),
            crypto.emailIndex("alice@x.com"),
        )
    }

    @Test
    fun `blind index differs across values and keys`() {
        assertNotEquals(crypto.phoneIndex("13800000000"), crypto.phoneIndex("13900000000"))
        assertNotEquals(crypto.phoneIndex("13800000000"), crypto.emailIndex("13800000000"))
        // 换 pepper = 全部 idx 列作废（另一把独立 pepper → 同明文索引不同）
        val other = UiamCryptoService(
            TestUiamCryptoKeys.decode(TestUiamCryptoKeys.MASTER_KEY_B64),
            TestUiamCryptoKeys.decode(TestUiamCryptoKeys.MASTER_KEY_B64),
        )
        assertNotEquals(crypto.phoneIndex("13800000000"), other.phoneIndex("13800000000"))
    }

    @Test
    fun `blind index of blank is null`() {
        assertNull(crypto.phoneIndex(null))
        assertNull(crypto.phoneIndex(""))
        assertNull(crypto.phoneIndex("   "))
        assertNull(crypto.emailIndex(null))
    }
}
