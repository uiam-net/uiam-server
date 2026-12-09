package net.uiam.authn.service.impl

import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.times
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.mockito.kotlin.anyOrNull
import org.mockito.kotlin.argThat
import org.springframework.beans.factory.ObjectProvider
import org.springframework.context.ApplicationEventPublisher
import net.uiam.authn.domain.entity.CredentialEntity
import net.uiam.authn.onetime.OneTimePasswordMarker
import net.uiam.authn.onetime.OneTimePasswordMarkerCodec
import net.uiam.authn.repository.CredentialRepository
import net.uiam.core.bridge.IPassThroughPasswordVerifier
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.repository.TenantRepository
import tech.zhenbei.unilibs.common.util.encrypt.PasswordUtils
import tech.zhenbei.unilibs.rest.problem.ProblemException
import java.time.OffsetDateTime

/**
 * [CredentialBaseServiceImpl] 一次性密码三职责单测（D5/D4/D7）：
 *
 * - D5：口令正确 + 未过期标记 → 403 `password_change_required`（单成员与批量两条
 *   验密路径统一），不发令牌的下游（markAsUsed）不发生；异常码 ≠ invalid_credentials，
 *   各登录入口的失败计数天然不命中；
 * - D4：标记过期 + 口令正确 → 视同不匹配（false / 空匹配），不泄露任何信息；
 * - D7：updatePassword（管理员重置 / reset/confirm / PUT profile/password 三条写
 *   密码路径的唯一漏斗）清除 secret_metadata 标记；裸 update(id, secretHash) 写哈希
 *   同口径清除（评审补强）。
 *
 * @author UIAM Team
 */
class CredentialBaseServiceImplOneTimePasswordTest {

    private val credentialStore = mock(CredentialRepository::class.java)
    private val membershipRepository = mock(MembershipRepository::class.java)
    private val tenantRepository = mock(TenantRepository::class.java)
    private val eventPublisher = mock(ApplicationEventPublisher::class.java)
    private val verifier = mock(IPassThroughPasswordVerifier::class.java)

    @Suppress("UNCHECKED_CAST")
    private val verifierProvider = mock(ObjectProvider::class.java) as ObjectProvider<IPassThroughPasswordVerifier>

    private val service = CredentialBaseServiceImpl(credentialStore, membershipRepository, tenantRepository, eventPublisher, verifierProvider)

    private fun bcryptHashOf(password: String): String =
        PasswordUtils.genHashPassword(password, CredentialBaseServiceImpl.PASSWORD_HASH_COST)

    private fun markerJson(validFor: java.time.Duration = java.time.Duration.ofHours(1)): String =
        OneTimePasswordMarkerCodec.write(
            OneTimePasswordMarker(
                issuedAt = OffsetDateTime.now(),
                expiresAt = OffsetDateTime.now().plus(validFor),
                issuedBy = "issuer-member-uuid",
                reason = "hr_issued",
            )
        )

    private fun passwordCredential(
        id: Long?,
        membershipId: Long,
        secretHash: String?,
        secretMetadata: String? = null,
    ) = CredentialEntity(
        id = id,
        uuid = id?.let { "cred-uuid-$it" },
        membershipId = membershipId,
        tenantId = 1L,
        scopeType = CredentialEntity.SCOPE_TENANT,
        credentialType = CredentialEntity.TYPE_PASSWORD,
        identifier = "zhangsan",
        secretHash = secretHash,
        secretMetadata = secretMetadata,
        isPrimary = true,
        status = CredentialEntity.STATUS_ACTIVE,
    )

    // ================================ D5：登录 403 ================================

    @Test
    fun `correct password with a valid one-time marker is rejected as password_change_required`() {
        val plain = "OneTime#Passw0rd!"
        `when`(credentialStore.findByMembershipId(11L, CredentialEntity.TYPE_PASSWORD)).thenReturn(
            passwordCredential(400L, 11L, bcryptHashOf(plain), markerJson())
        )

        val ex = assertFailsWith<ProblemException> { service.verifyPasswordForMembership(11L, plain) }

        assertEquals("password_change_required", ex.code, "必须统一答 password_change_required（403 problem）")
        assertTrue(ex.code != "invalid_credentials", "不得折算为 invalid_credentials（不进失败计数）")
        // markAsUsed / rehash 均不发生：无任何 credentialStore.update
        verify(credentialStore, never()).update(anyOrNull())
    }

    @Test
    fun `batch verify with a valid one-time marker on a matching candidate is rejected as password_change_required`() {
        val plain = "OneTime#Passw0rd!"
        `when`(credentialStore.findByMembershipIdsAndType(listOf(1L, 2L), CredentialEntity.TYPE_PASSWORD))
            .thenReturn(listOf(passwordCredential(400L, 2L, bcryptHashOf(plain), markerJson())))

        val ex = assertFailsWith<ProblemException> { service.verifyPasswordAcrossMemberships(listOf(1L, 2L), plain) }

        assertEquals("password_change_required", ex.code)
        verify(credentialStore, never()).update(anyOrNull())
    }

    // ================================ D4：过期视同不匹配 ================================

    @Test
    fun `expired one-time marker behaves as a plain credential mismatch`() {
        val plain = "OneTime#Passw0rd!"
        `when`(credentialStore.findByMembershipId(11L, CredentialEntity.TYPE_PASSWORD)).thenReturn(
            passwordCredential(400L, 11L, bcryptHashOf(plain), markerJson(java.time.Duration.ofMinutes(-1)))
        )

        assertFalse(service.verifyPasswordForMembership(11L, plain), "过期临时密码登录必须按普通凭据错误处理")
        verify(credentialStore, never()).update(anyOrNull())
    }

    @Test
    fun `expired one-time marker in batch verify is skipped as a mismatch`() {
        val plain = "OneTime#Passw0rd!"
        `when`(credentialStore.findByMembershipIdsAndType(listOf(1L), CredentialEntity.TYPE_PASSWORD))
            .thenReturn(listOf(passwordCredential(400L, 1L, bcryptHashOf(plain), markerJson(java.time.Duration.ofMinutes(-1)))))

        val matched = service.verifyPasswordAcrossMemberships(listOf(1L), plain)

        assertTrue(matched.isEmpty(), "过期临时密码的候选必须视同不匹配")
        verify(credentialStore, never()).update(anyOrNull())
    }

    @Test
    fun `credentials without a marker keep the plain verify semantics`() {
        val plain = "Regular#Passw0rd!"
        `when`(credentialStore.findByMembershipId(11L, CredentialEntity.TYPE_PASSWORD)).thenReturn(
            passwordCredential(400L, 11L, bcryptHashOf(plain))
        )

        assertTrue(service.verifyPasswordForMembership(11L, plain), "无标记凭证不受本特性影响")
    }

    // ================================ D7：写密码清标记 ================================

    @Test
    fun `updatePassword clears the one-time marker on the stored credential`() {
        val existing = passwordCredential(400L, 11L, bcryptHashOf("Old#Passw0rd!"), markerJson())
        `when`(credentialStore.findByUuidOrId("400")).thenReturn(existing)

        service.updatePassword("400", "Brand#New#Passw0rd!")

        // mockito 5 + Kotlin：ArgumentCaptor.capture() 有 null 检查限制，用 argThat 断言落库实体
        verify(credentialStore, times(1)).update(
            argThat {
                id == 400L && secretMetadata == null && PasswordUtils.checkPassword("Brand#New#Passw0rd!", secretHash)
            }
        )
    }

    @Test
    fun `raw update with a new hash also clears the one-time marker`() {
        val existing = passwordCredential(400L, 11L, bcryptHashOf("Old#Passw0rd!"), markerJson())
        `when`(credentialStore.findById(400L)).thenReturn(existing)

        service.update(400L, "Plain#Replaced#Hash!")

        verify(credentialStore, times(1)).update(
            argThat { id == 400L && secretMetadata == null && secretHash == "Plain#Replaced#Hash!" }
        )
    }
}
