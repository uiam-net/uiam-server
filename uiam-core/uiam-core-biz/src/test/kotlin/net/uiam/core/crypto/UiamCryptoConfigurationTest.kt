package net.uiam.core.crypto

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows

/**
 * 等保 P2 装配守卫测试（uiam 口径：**缺失/非法/两钥同值即拒绝启动**，方案 §二）。
 *
 * [UiamCryptoConfiguration.uiamCryptoService] 在 bean 创建处校验后装配并
 * [UiamCryptoHolder.set]——静态面（RSQL adapter）依赖 holder 就位。
 */
class UiamCryptoConfigurationTest {

    private val configuration = UiamCryptoConfiguration()

    @AfterEach
    fun resetHolder() {
        UiamCryptoHolder.clear()
    }

    private fun props(master: String = TestUiamCryptoKeys.MASTER_KEY_B64, blind: String = TestUiamCryptoKeys.BLIND_INDEX_KEY_B64) =
        UiamCryptoProperties(masterKey = master, blindIndexKey = blind)

    @Test
    fun `valid keys assemble service and set holder`() {
        val service = configuration.uiamCryptoService(props())
        assertSame(service, UiamCryptoHolder.require())
        // 冒烟：加密往返可用
        assertEquals("x", service.decrypt(service.encrypt("x")))
    }

    @Test
    fun `missing master key rejects startup`() {
        val ex = assertThrows<IllegalStateException> {
            configuration.uiamCryptoService(props(master = ""))
        }
        assertTrue(ex.message!!.contains("UIAM_CRYPTO_MASTER_KEY"), ex.message)
    }

    @Test
    fun `missing blind index key rejects startup`() {
        val ex = assertThrows<IllegalStateException> {
            configuration.uiamCryptoService(props(blind = ""))
        }
        assertTrue(ex.message!!.contains("UIAM_CRYPTO_BLIND_INDEX_KEY"), ex.message)
    }

    @Test
    fun `invalid base64 or wrong key length rejects startup`() {
        assertThrows<IllegalStateException> { configuration.uiamCryptoService(props(master = "not-base64!!")) }
        // 16 字节 = 非法（必须 32 字节）
        assertThrows<IllegalStateException> {
            configuration.uiamCryptoService(props(master = "MDEyMzQ1Njc4OWFiY2RlZg=="))
        }
        assertThrows<IllegalStateException> {
            configuration.uiamCryptoService(props(blind = "MDEyMzQ1Njc4OWFiY2RlZg=="))
        }
    }

    @Test
    fun `identical keys reject startup`() {
        val same = TestUiamCryptoKeys.MASTER_KEY_B64
        val ex = assertThrows<IllegalStateException> {
            configuration.uiamCryptoService(props(master = same, blind = same))
        }
        assertTrue(ex.message!!.contains("同一值"), ex.message)
    }
}
