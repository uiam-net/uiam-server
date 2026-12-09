package net.uiam.authn.service.impl

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import net.uiam.authn.config.MfaProperties
import net.uiam.authn.domain.entity.MfaCredentialEntity
import net.uiam.authn.repository.SecurityRepository
import java.time.OffsetDateTime

/**
 * [MfaServiceImpl.listFactors] 单元测试（U1 user-app completion Task 2）。
 *
 * 因子清单只暴露"已启用且已验证"的凭证：待激活的 TOTP setup 行与临时验证码
 * （isVerified=false）不得出现；映射仅取 uuid / 类型 / 绑定与最近使用时间，
 * 不泄露 secret 材料（secret/hash/backupCodes 不进 Resp）。
 */
class MfaFactorListTest {

    private val securityStore = mock(SecurityRepository::class.java)

    private val service = MfaServiceImpl(
        securityStore = securityStore,
        mfaProperties = MfaProperties(),
    )

    private val boundAt = OffsetDateTime.parse("2026-09-01T00:00:00Z")
    private val usedAt = OffsetDateTime.parse("2026-09-08T12:00:00Z")

    private fun enrolledTotp(uuid: String = "mfa-uuid-7"): MfaCredentialEntity =
        MfaCredentialEntity.createTotp(userId = 42L, secret = "JBSWY3DPEHPK3PXP", name = "authenticator").apply {
            id = 7L
            this.uuid = uuid
            isEnabled = true
            isVerified = true
            // 注意：apply 接收者的同名成员会遮蔽外层属性，故用 boundAt/usedAt 命名测试常量
            createdAt = boundAt
            lastUsedAt = usedAt
        }

    @Test
    fun `listFactors returns only enabled and verified credentials`() {
        val pendingSetup = MfaCredentialEntity.createTotp(userId = 42L, secret = "pending-secret").apply {
            id = 8L
            uuid = "mfa-uuid-8"
            isEnabled = true
            isVerified = false
        }
        val temporarySmsCode = MfaCredentialEntity(
            userId = 42L,
            type = "SMS",
            secret = "123456",
            isEnabled = true,
            isVerified = false,
        )
        `when`(securityStore.listAllMfaByUserId(42L))
            .thenReturn(listOf(enrolledTotp(), pendingSetup, temporarySmsCode))

        val factors = service.listFactors(42L)

        assertEquals(1, factors.size, "待激活 setup 行与临时验证码不得出现在因子清单")
        val factor = factors[0]
        assertEquals("mfa-uuid-7", factor.credentialId)
        assertEquals("TOTP", factor.type)
        assertEquals(boundAt, factor.createdAt)
        assertEquals(usedAt, factor.lastUsedAt)
    }

    @Test
    fun `listFactors returns empty list when nothing enrolled`() {
        `when`(securityStore.listAllMfaByUserId(42L)).thenReturn(emptyList())

        assertTrue(service.listFactors(42L).isEmpty())
    }

    @Test
    fun `listFactors falls back to internal id string when uuid missing`() {
        val legacy = enrolledTotp().apply { uuid = null }
        `when`(securityStore.listAllMfaByUserId(42L)).thenReturn(listOf(legacy))

        val factors = service.listFactors(42L)

        assertEquals(1, factors.size)
        assertEquals("7", factors[0].credentialId, "存量行 uuid 缺失时回退内部 id 字符串（删除端点同款解析口径）")
        assertEquals("TOTP", factors[0].type)
    }
}
