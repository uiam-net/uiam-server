package net.uiam.authn.service.impl

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.Mockito.any
import org.mockito.Mockito.eq
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import net.uiam.authn.config.MfaProperties
import net.uiam.authn.domain.entity.MfaCredentialEntity
import net.uiam.authn.repository.SecurityRepository
import net.uiam.core.service.security.SecretEncryptionService
import org.springframework.mock.env.MockEnvironment

/**
 * TOTP 防重放与验证码生成安全（integration-scenarios 073）：
 * 同一动态码在时间窗内二次提交必须失败；SMS/Email 验证码必须 SecureRandom 生成。
 */
class MfaReplayAndCodeGenerationTest {

    private val securityStore = mock(SecurityRepository::class.java)
    private val encryption = SecretEncryptionService(MockEnvironment().withProperty("x", "y"))

    private lateinit var service: MfaServiceImpl

    private val totpSecret = "JBSWY3DPEHPK3PXP"

    private fun totpCredential() = MfaCredentialEntity.createTotp(
        userId = 42L, secret = encryption.encrypt(totpSecret), name = "authenticator"
    ).apply {
        id = 7L
        uuid = "mfa-uuid-7"
        isVerified = true
        isEnabled = true
    }

    @BeforeEach
    fun setUp() {
        service = MfaServiceImpl(
            securityStore = securityStore,
            mfaProperties = MfaProperties(),
            secretEncryptionService = encryption
        )
        `when`(securityStore.findMfaByUserIdAndTypeEnabledVerified(eq(42L) ?: 0L, eq("TOTP") ?: ""))
            .thenReturn(totpCredential())
        `when`(securityStore.updateMfa(any(MfaCredentialEntity::class.java) ?: MfaCredentialEntity())).thenReturn(1)
    }

    private fun currentTotpCode(): String =
        net.uiam.authn.util.TotpUtil.generateCurrentCode(totpSecret, 30, "HmacSHA1")
            .toString().padStart(6, '0')

    @Test
    fun `same totp code accepted once then rejected as replay`() {
        val code = currentTotpCode()

        assertTrue(service.verifyMfaCode(42L, code).success, "首次提交通过")
        val second = service.verifyMfaCode(42L, code)
        assertFalse(second.success, "同一动态码时间窗内二次提交必须失败（防重放）")
    }

    @Test
    fun `replay flag is per user`() {
        val code = currentTotpCode()

        assertTrue(service.verifyMfaCode(42L, code).success)
        // 其他用户（有自己凭证）不受影响：换个 userId 的守卫不命中
        `when`(securityStore.findMfaByUserIdAndTypeEnabledVerified(eq(43L) ?: 0L, eq("TOTP") ?: ""))
            .thenReturn(totpCredential())
        assertTrue(service.verifyMfaCode(43L, code).success, "防重放标记按 userId 隔离")
    }

    @Test
    fun `verification codes use secure random`() {
        // 静态断言：生成路径不得回退 java.util.Random（073 修复点——原 Random() 可预测）
        val impl = String(
            java.nio.file.Files.readAllBytes(
                java.nio.file.Path.of(
                    "src/main/kotlin/net/uiam/authn/service/impl/MfaServiceImpl.kt"
                )
            )
        )
        assertFalse(
            impl.contains("val random = Random()"),
            "验证码生成不得使用 java.util.Random（可预测）"
        )
        assertTrue(
            impl.contains("SecureRandom()"),
            "验证码生成必须使用 SecureRandom"
        )
    }
}
