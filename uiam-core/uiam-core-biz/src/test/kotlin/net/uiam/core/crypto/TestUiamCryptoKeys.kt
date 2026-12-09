package net.uiam.core.crypto

import java.util.Base64

/**
 * 测试用固定密钥夹具：Base64 编码的 32 字节确定性密钥（非密，仅测试面）。
 *
 * 任何需要 UiamCryptoService 的测试（仓储边界/编译器/RSQL adapter/装配守卫）
 * 统一经此处取实例，避免散落的 key 字面量。
 */
object TestUiamCryptoKeys {

    /** 32 字节 0x00..0x1f 的 Base64 —— 主密钥（AES-256）。 */
    val MASTER_KEY_B64: String = base64Of32Bytes(0x00)

    /** 32 字节 0x20..0x3f 的 Base64 —— 盲索引 pepper（HMAC），与主密钥不同值。 */
    val BLIND_INDEX_KEY_B64: String = base64Of32Bytes(0x20)

    fun service(): UiamCryptoService = UiamCryptoService(
        decode(MASTER_KEY_B64),
        decode(BLIND_INDEX_KEY_B64),
    )

    /** 装配守卫测试用：按原样解码（守卫拒绝非法输入的用例自行传字面量）。 */
    fun decode(b64: String): ByteArray = java.util.Base64.getDecoder().decode(b64)

    private fun base64Of32Bytes(start: Int): String {
        val bytes = ByteArray(32) { i -> (start + i).toByte() }
        return Base64.getEncoder().encodeToString(bytes)
    }
}
