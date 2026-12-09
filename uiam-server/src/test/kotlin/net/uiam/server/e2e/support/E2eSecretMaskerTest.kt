package net.uiam.server.e2e.support

import org.junit.jupiter.api.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * E2E 失败消息脱敏器覆盖测试（Task 12 复审 round 1）。
 *
 * 审查发现 `masked()` 在 Order 1/2 的创建/轮换响应断言里先于秘密登记被调用，
 * 明文 `client_secret` 会原样进入失败消息——修正要求「登记过的秘密」与
 * 「显式传入的秘密」两条路径都被证明有效，且不依赖字段赋值顺序。
 *
 * @author UIAM Team
 */
class E2eSecretMaskerTest {

    @Test
    fun `secret already registered is redacted`() {
        val body = """{"id":"src-1","sidecar_credentials":{"client_id":"c-1","client_secret":"registered-secret-42"}}"""
        val out = E2eSecretMasker.mask(body, registered = listOf("registered-secret-42"))
        assertFalse(out.contains("registered-secret-42"), "已登记秘密必须被脱敏: $out")
        assertTrue(out.contains(E2eSecretMasker.MASK), "脱敏后应出现统一掩码: $out")
    }

    @Test
    fun `secret passed explicitly is redacted even when nothing is registered`() {
        val body = """{"sidecar_credentials":{"client_secret":"fresh-issued-secret-7"},"old_secret_expires_at":"2026-12-06T00:00:00Z"}"""
        val out = E2eSecretMasker.mask(body, "fresh-issued-secret-7", registered = emptyList())
        assertFalse(out.contains("fresh-issued-secret-7"), "显式传入的秘密在零登记状态下也必须被脱敏: $out")
        assertTrue(out.contains(E2eSecretMasker.MASK), "脱敏后应出现统一掩码: $out")
        assertTrue(out.contains("old_secret_expires_at"), "非秘密字段应原样保留供排障: $out")
    }

    @Test
    fun `jwt shaped token is redacted without knowing the secret`() {
        val body = """{"access_token":"eyJaaa.BBB.ccc","token_type":"Bearer","sub":"emp-b"}"""
        val out = E2eSecretMasker.mask(body)
        assertFalse(out.contains("eyJaaa.BBB.ccc"), "JWT 形态令牌必须无条件脱敏: $out")
        assertEquals("""{"access_token":"***","token_type":"Bearer","sub":"emp-b"}""", out)
    }
}
