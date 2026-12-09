package net.uiam.authn.service.impl

import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.Mockito.inOrder
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.times
import org.mockito.Mockito.verify
import org.mockito.Mockito.verifyNoInteractions
import org.mockito.Mockito.`when`
import org.mockito.kotlin.any
import org.mockito.kotlin.anyOrNull
import org.mockito.kotlin.argThat
import org.springframework.beans.factory.ObjectProvider
import org.springframework.context.ApplicationEventPublisher
import net.uiam.authn.domain.entity.CredentialEntity
import net.uiam.authn.domain.event.AccountSecurityChangedEvent
import net.uiam.authn.repository.CredentialRepository
import net.uiam.core.bridge.IPassThroughPasswordVerifier
import net.uiam.core.bridge.PassThroughVerifyResult
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.repository.TenantRepository
import tech.zhenbei.unilibs.common.util.encrypt.PasswordUtils
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * [CredentialBaseServiceImpl] 透传验密 + legacy 口令 bcrypt 迁移单测：
 *
 * - 无可用本地凭证（无行 / 空密文）→ 透传认证兜底，VERIFIED 即迁移落 BCrypt(cost 12)；
 * - REJECTED / NOT_APPLICABLE → false 且零写入；
 * - identity_source_unreachable（503）原样上抛，绝不折算为「密码错误」；
 * - 批量验密先本地 bcrypt，全落空才按序透传：VERIFIED 即止、不可达记住最后重抛。
 *
 * @author UIAM Team
 */
class CredentialBaseServiceImplPassThroughTest {

    private val credentialStore = mock(CredentialRepository::class.java)
    private val membershipRepository = mock(MembershipRepository::class.java)
    private val tenantRepository = mock(TenantRepository::class.java)
    private val eventPublisher = mock(ApplicationEventPublisher::class.java)
    private val verifier = mock(IPassThroughPasswordVerifier::class.java)

    @Suppress("UNCHECKED_CAST")
    private val verifierProvider = mock(ObjectProvider::class.java) as ObjectProvider<IPassThroughPasswordVerifier>

    private lateinit var service: CredentialBaseServiceImpl

    private fun bcryptHashOf(password: String): String = PasswordUtils.genHashPassword(password, CredentialBaseServiceImpl.PASSWORD_HASH_COST)

    private fun passwordCredential(
        id: Long?,
        membershipId: Long,
        secretHash: String?,
        status: Int = CredentialEntity.STATUS_ACTIVE,
    ) = CredentialEntity(
        id = id,
        uuid = id?.let { "cred-uuid-$it" },
        membershipId = membershipId,
        tenantId = 1L,
        scopeType = CredentialEntity.SCOPE_TENANT,
        credentialType = CredentialEntity.TYPE_PASSWORD,
        identifier = "zhangsan",
        secretHash = secretHash,
        isPrimary = true,
        status = status,
    )

    private fun serviceWithProvider(provider: ObjectProvider<IPassThroughPasswordVerifier>?): CredentialBaseServiceImpl =
        CredentialBaseServiceImpl(credentialStore, membershipRepository, tenantRepository, eventPublisher, provider)

    /**
     * stub insert 像真实仓储一样补 id/uuid（prepareForInsert 语义）。
     *
     * insert 断言用落库时刻的快照（CredentialEntity 可变：随后 update(501, hash) 原地改写
     * 同一实例的 secretHash，而 Mockito argThat 在 verify 时刻才求值，会看到改写后的值）；
     * findById 返回活跃实例，供 service.update 原地改写后经 credentialStore.update 落库。
     */
    private fun stubInsertAssigningId(newId: Long) {
        var inserted: CredentialEntity? = null
        `when`(credentialStore.insert(anyOrNull())).thenAnswer { inv ->
            val entity = inv.getArgument<CredentialEntity>(0)
            entity.id = newId
            entity.uuid = "cred-uuid-$newId"
            inserted = entity
            insertSnapshots[newId] = entity.copy()
            1
        }
        `when`(credentialStore.findById(newId)).thenAnswer { inserted }
    }

    /** insert 落库时刻的实体快照（按分配的 id 索引），insert 断言的数据源。 */
    private val insertSnapshots = mutableMapOf<Long, CredentialEntity>()

    /**
     * bcrypt cost 12 形态校验（$2a$12$… 前缀）。用与 rehashIfNeeded 同款 split('$') 口径——
     * Regex.matches 要求全串匹配，前缀正则永远命不中完整 hash。
     */
    private fun hasBcryptCost12(hash: String?): Boolean {
        if (hash == null) return false
        val segments = hash.split('$')
        return segments.getOrNull(1) in setOf("2a", "2b", "2y") && segments.getOrNull(2) == "12"
    }

    // ================================ 单成员路径 ================================

    @Test
    fun `hash-less member verified by the sidecar gets a bcrypt cost 12 credential and returns true`() {
        service = serviceWithProvider(verifierProvider)
        `when`(verifierProvider.ifAvailable).thenReturn(verifier)
        `when`(membershipRepository.findMembershipByIdUnscoped(11L)).thenReturn(
            MembershipEntity(
                id = 11L, uuid = "member-uuid-11", tenantId = 1L, username = "zhangsan",
            )
        )
        `when`(credentialStore.findByMembershipId(11L, CredentialEntity.TYPE_PASSWORD)).thenReturn(null)
        `when`(verifier.verify(11L, "plain-pw")).thenReturn(PassThroughVerifyResult.VERIFIED)
        stubInsertAssigningId(501L)

        val result = service.verifyPasswordForMembership(11L, "plain-pw")

        assertTrue(result)
        // 新建凭证行：password=null → 落库时无密文，tenant/identifier 取自 membership
        val inserted = checkNotNull(insertSnapshots[501L]) { "insert 必须发生" }
        assertEquals(11L, inserted.membershipId)
        assertEquals(1L, inserted.tenantId)
        assertEquals("zhangsan", inserted.identifier)
        assertEquals(CredentialEntity.TYPE_PASSWORD, inserted.credentialType)
        assertEquals(null, inserted.secretHash, "password=null → 落库时不得带密文")
        // 随后 update 写入 BCrypt cost 12 hash
        verify(credentialStore).update(
            argThat { id == 501L && hasBcryptCost12(secretHash) }
        )
    }

    @Test
    fun `existing credential row with a null hash is updated in place`() {
        service = serviceWithProvider(verifierProvider)
        `when`(verifierProvider.ifAvailable).thenReturn(verifier)
        `when`(membershipRepository.findMembershipByIdUnscoped(11L)).thenReturn(
            MembershipEntity(
                id = 11L, uuid = "member-uuid-11", tenantId = 1L, username = "zhangsan",
            )
        )
        val existing = passwordCredential(id = 400L, membershipId = 11L, secretHash = null)
        `when`(credentialStore.findByMembershipId(11L, CredentialEntity.TYPE_PASSWORD)).thenReturn(existing)
        `when`(verifier.verify(11L, "plain-pw")).thenReturn(PassThroughVerifyResult.VERIFIED)
        `when`(credentialStore.findById(400L)).thenReturn(existing)

        val result = service.verifyPasswordForMembership(11L, "plain-pw")

        assertTrue(result)
        verify(credentialStore, never()).insert(anyOrNull())
        verify(credentialStore).update(
            argThat { id == 400L && hasBcryptCost12(secretHash) }
        )
    }

    @Test
    fun `rejected by the sidecar returns false and writes no credential`() {
        service = serviceWithProvider(verifierProvider)
        `when`(verifierProvider.ifAvailable).thenReturn(verifier)
        `when`(credentialStore.findByMembershipId(11L, CredentialEntity.TYPE_PASSWORD)).thenReturn(null)
        `when`(verifier.verify(11L, "plain-pw")).thenReturn(PassThroughVerifyResult.REJECTED)

        val result = service.verifyPasswordForMembership(11L, "plain-pw")

        assertEquals(false, result)
        verify(credentialStore, never()).insert(anyOrNull())
        verify(credentialStore, never()).update(anyOrNull())
        verify(eventPublisher, never()).publishEvent(any<AccountSecurityChangedEvent>())
    }

    @Test
    fun `not applicable returns false`() {
        // 装配了 verifier 但该成员不适用
        service = serviceWithProvider(verifierProvider)
        `when`(verifierProvider.ifAvailable).thenReturn(verifier)
        `when`(credentialStore.findByMembershipId(11L, CredentialEntity.TYPE_PASSWORD)).thenReturn(null)
        `when`(verifier.verify(11L, "plain-pw")).thenReturn(PassThroughVerifyResult.NOT_APPLICABLE)
        assertEquals(false, service.verifyPasswordForMembership(11L, "plain-pw"))
        verify(credentialStore, never()).insert(anyOrNull())

        // 无 verifier bean（ObjectProvider.ifAvailable = null / provider 缺失）→ 同样 false
        @Suppress("UNCHECKED_CAST")
        val emptyProvider = mock(ObjectProvider::class.java) as ObjectProvider<IPassThroughPasswordVerifier>
        `when`(emptyProvider.ifAvailable).thenReturn(null)
        val noBeanService = serviceWithProvider(emptyProvider)
        assertEquals(false, noBeanService.verifyPasswordForMembership(11L, "plain-pw"))

        val noProviderService = serviceWithProvider(null)
        assertEquals(false, noProviderService.verifyPasswordForMembership(11L, "plain-pw"))
        verify(verifier, times(1)).verify(11L, "plain-pw")
    }

    @Test
    fun `unreachable sidecar propagates identity_source_unreachable`() {
        service = serviceWithProvider(verifierProvider)
        `when`(verifierProvider.ifAvailable).thenReturn(verifier)
        `when`(credentialStore.findByMembershipId(11L, CredentialEntity.TYPE_PASSWORD)).thenReturn(null)
        `when`(verifier.verify(11L, "plain-pw")).thenThrow(
            ProblemException("identity_source_unreachable", detail = "源不在线")
        )

        val ex = assertFailsWith<ProblemException> { service.verifyPasswordForMembership(11L, "plain-pw") }
        assertEquals("identity_source_unreachable", ex.code)
        verify(credentialStore, never()).insert(anyOrNull())
        verify(eventPublisher, never()).publishEvent(any<AccountSecurityChangedEvent>())
    }

    // ================================ 批量路径 ================================

    @Test
    fun `batch verify prefers local bcrypt and only falls back when nothing matched`() {
        service = serviceWithProvider(verifierProvider)
        `when`(verifierProvider.ifAvailable).thenReturn(verifier)
        val local = passwordCredential(id = 300L, membershipId = 1L, secretHash = bcryptHashOf("pw"))
        `when`(credentialStore.findByMembershipIdsAndType(listOf(1L, 2L), CredentialEntity.TYPE_PASSWORD))
            .thenReturn(listOf(local))

        val matched = service.verifyPasswordAcrossMemberships(listOf(1L, 2L), "pw")

        assertEquals(listOf(1L), matched)
        verifyNoInteractions(verifier)
    }

    @Test
    fun `batch verify tries every reachable candidate before failing with identity_source_unreachable`() {
        service = serviceWithProvider(verifierProvider)
        `when`(verifierProvider.ifAvailable).thenReturn(verifier)
        `when`(credentialStore.findByMembershipIdsAndType(listOf(1L, 2L), CredentialEntity.TYPE_PASSWORD))
            .thenReturn(emptyList())
        `when`(verifier.verify(1L, "pw")).thenThrow(
            ProblemException("identity_source_unreachable", detail = "源不在线")
        )
        `when`(verifier.verify(2L, "pw")).thenReturn(PassThroughVerifyResult.REJECTED)

        val ex = assertFailsWith<ProblemException> {
            service.verifyPasswordAcrossMemberships(listOf(1L, 2L), "pw")
        }

        assertEquals("identity_source_unreachable", ex.code)
        val order = inOrder(verifier)
        order.verify(verifier).verify(1L, "pw")
        order.verify(verifier).verify(2L, "pw")
        verify(credentialStore, never()).insert(anyOrNull())
    }

    @Test
    fun `batch verify migrates only the verified candidate`() {
        service = serviceWithProvider(verifierProvider)
        `when`(verifierProvider.ifAvailable).thenReturn(verifier)
        `when`(membershipRepository.findMembershipByIdUnscoped(2L)).thenReturn(
            MembershipEntity(
                id = 2L, uuid = "member-uuid-2", tenantId = 1L, username = "lisi",
            )
        )
        `when`(credentialStore.findByMembershipIdsAndType(listOf(1L, 2L, 3L), CredentialEntity.TYPE_PASSWORD))
            .thenReturn(emptyList())
        `when`(verifier.verify(1L, "pw")).thenReturn(PassThroughVerifyResult.REJECTED)
        `when`(verifier.verify(2L, "pw")).thenReturn(PassThroughVerifyResult.VERIFIED)
        `when`(credentialStore.findByMembershipId(2L, CredentialEntity.TYPE_PASSWORD)).thenReturn(null)
        stubInsertAssigningId(502L)

        val matched = service.verifyPasswordAcrossMemberships(listOf(1L, 2L, 3L), "pw")

        assertEquals(listOf(2L), matched)
        val inserted = checkNotNull(insertSnapshots[502L]) { "insert 必须发生" }
        assertEquals(2L, inserted.membershipId)
        assertEquals("lisi", inserted.identifier)
        assertEquals(1L, inserted.tenantId)
        assertEquals(null, inserted.secretHash)
        verify(credentialStore).update(
            argThat { id == 502L && hasBcryptCost12(secretHash) }
        )
        // VERIFIED 即止：第 3 个候选不再尝试
        verify(verifier, never()).verify(3L, "pw")
    }

    // ================================ 事件 ================================

    @Test
    fun `LEGACY_PASSWORD_MIGRATED event is published once`() {
        service = serviceWithProvider(verifierProvider)
        `when`(verifierProvider.ifAvailable).thenReturn(verifier)
        `when`(membershipRepository.findMembershipByIdUnscoped(11L)).thenReturn(
            MembershipEntity(
                id = 11L, uuid = "member-uuid-11", tenantId = 1L, username = "zhangsan",
            )
        )
        `when`(credentialStore.findByMembershipId(11L, CredentialEntity.TYPE_PASSWORD)).thenReturn(null)
        `when`(verifier.verify(11L, "plain-pw")).thenReturn(PassThroughVerifyResult.VERIFIED)
        stubInsertAssigningId(501L)

        assertTrue(service.verifyPasswordForMembership(11L, "plain-pw"))

        val captor = ArgumentCaptor.forClass(AccountSecurityChangedEvent::class.java)
        verify(eventPublisher, times(1)).publishEvent(captor.capture())
        val event = captor.value
        assertEquals("LEGACY_PASSWORD_MIGRATED", event.changeType)
        assertEquals(11L, event.userId)
        assertEquals("zhangsan", event.username)
        assertEquals(null, event.operatorId)
        assertEquals("erp-sidecar", event.operatorUsername)
        assertEquals("legacy password migrated to bcrypt", event.detail)
        assertEquals(1L, event.tenantId)
    }
}
