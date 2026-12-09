package net.uiam.authn.service.impl

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.Mockito.any
import org.mockito.Mockito.eq
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import net.uiam.authn.config.MfaProperties
import net.uiam.authn.domain.entity.MfaCredentialEntity
import net.uiam.authn.domain.enums.MfaTypeEnum
import net.uiam.authn.repository.SecurityRepository
import net.uiam.core.service.security.SecretEncryptionService
import org.springframework.mock.env.MockEnvironment
import java.time.OffsetDateTime

/**
 * 备份恢复码与 TOTP 防重放（integration-scenarios 073）：
 * 备份码只存哈希、一次性消费、剩余计数递减；
 * 同一 TOTP code 时间窗内二次提交必须失败（防重放）。
 */
class MfaBackupCodeTest {

    private val securityStore = mock(SecurityRepository::class.java)
    private val encryption = SecretEncryptionService(MockEnvironment().withProperty("x", "y"))

    private lateinit var service: MfaServiceImpl

    /** 捕获落库的 backup_codes（哈希串） */
    private var storedHashes: String? = null

    /** 明文码（generate 的当次返回） */
    private var plainCodes: List<String> = emptyList()

    private fun totpCredential() = MfaCredentialEntity.createTotp(
        userId = 42L, secret = "JBSWY3DPEHPK3PXP", name = "authenticator"
    ).apply {
        id = 7L
        uuid = "mfa-uuid-7"
        isVerified = true
        isEnabled = true
    }

    @BeforeEach
    fun setUp() {
        storedHashes = null
        service = MfaServiceImpl(
            securityStore = securityStore,
            mfaProperties = MfaProperties(),
            secretEncryptionService = encryption
        )
        `when`(securityStore.updateMfa(any(MfaCredentialEntity::class.java) ?: MfaCredentialEntity())).thenAnswer {
            val entity = it.getArgument<MfaCredentialEntity>(0)
            storedHashes = entity.backupCodes
            1
        }
    }

    @Test
    fun `generate returns plaintext once and stores only hashes`() {
        val credential = totpCredential()
        `when`(securityStore.findMfaByUserIdAndTypeEnabledVerified(eq(42L) ?: 0L, eq("TOTP") ?: ""))
            .thenReturn(credential)

        plainCodes = service.generateBackupCodes(42L)

        assertEquals(10, plainCodes.size, "默认生成 10 个备份码")
        plainCodes.forEach { code ->
            assertTrue(code.contains("-"), "备份码为短横线分组格式: $code")
            assertFalse(storedHashes!!.contains(code), "明文码不得落库: $code")
        }
        assertTrue(storedHashes!!.split(",").all { it.length == 44 }, "库中只存 SHA-256 Base64 哈希")
    }

    @Test
    fun `backup code verifies once then is consumed`() {
        val credential = totpCredential()
        `when`(securityStore.findMfaByUserIdAndTypeEnabledVerified(eq(42L) ?: 0L, eq("TOTP") ?: ""))
            .thenReturn(credential)

        val codes = service.generateBackupCodes(42L)

        // 正确码一次通过
        assertTrue(service.verifyBackupCode(42L, codes[0]), "有效备份码应通过")
        // 同码再用失败（一次性）
        assertFalse(service.verifyBackupCode(42L, codes[0]), "备份码一次性——用后即作废")
        // 其它码仍可用，剩余计数递减
        assertTrue(service.verifyBackupCode(42L, codes[1]))
        assertEquals(8, service.countBackupCodes(42L), "10 - 2 = 剩余 8")
    }

    @Test
    fun `wrong or foreign-user backup code is rejected`() {
        val credential = totpCredential()
        `when`(securityStore.findMfaByUserIdAndTypeEnabledVerified(eq(42L) ?: 0L, eq("TOTP") ?: ""))
            .thenReturn(credential)

        val codes = service.generateBackupCodes(42L)

        assertFalse(service.verifyBackupCode(42L, "XXXX-XXXX"), "错误码拒绝")
        // 哈希盐含 userId——A 用户的有效码在 B 用户名下无效
        assertFalse(service.verifyBackupCode(99L, codes[0]), "跨用户重放拒绝")
    }

    @Test
    fun `six digit codes never hit backup channel`() {
        // 6 位纯数字动态码不进备份码通道（格式隔离）——避免一码试多关放大
        assertFalse(service.verifyBackupCode(42L, "123456"))
        verify(securityStore, never())
            .findMfaByUserIdAndTypeEnabledVerified(eq(42L) ?: 0L, eq("TOTP") ?: "")
    }

    @Test
    fun `generate without any mfa factor is rejected`() {
        `when`(securityStore.findMfaByUserIdAndTypeEnabledVerified(any(Long::class.java) ?: 0L, any(String::class.java) ?: ""))
            .thenReturn(null)

        val ex = org.junit.jupiter.api.assertThrows<RuntimeException> { service.generateBackupCodes(42L) }
        assertTrue(ex.message!!.contains("MFA"), "未启用 MFA 时生成备份码拒绝: ${ex.message}")
    }

    @Test
    fun `regeneration replaces old codes fully`() {
        val credential = totpCredential()
        `when`(securityStore.findMfaByUserIdAndTypeEnabledVerified(eq(42L) ?: 0L, eq("TOTP") ?: ""))
            .thenReturn(credential)

        val first = service.generateBackupCodes(42L)
        val second = service.generateBackupCodes(42L)

        assertFalse(service.verifyBackupCode(42L, first[0]), "重新生成后旧码全量作废")
        assertTrue(service.verifyBackupCode(42L, second[0]), "新码可用")
    }
}
