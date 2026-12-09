package net.uiam.authn.service.impl

import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.mockito.kotlin.any
import org.mockito.kotlin.anyOrNull
import org.mockito.kotlin.argThat
import net.uiam.authn.config.SpacePasswordPolicy
import net.uiam.authn.domain.entity.CredentialEntity
import net.uiam.authn.onetime.OneTimePasswordMarker
import net.uiam.authn.onetime.OneTimePasswordMarkerCodec
import net.uiam.authn.repository.CredentialRepository
import net.uiam.authn.service.ICredentialBaseService
import net.uiam.authn.service.ILoginAttemptTracker
import net.uiam.authn.service.ISpacePasswordPolicyService
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.domain.resp.SpaceResp
import net.uiam.core.domain.resp.TenantResp
import net.uiam.core.service.identity.IMembershipInternalService
import net.uiam.core.service.system.ITenantBaseService
import net.uiam.core.service.user.ISpaceService
import tech.zhenbei.unilibs.common.util.encrypt.PasswordUtils
import tech.zhenbei.unilibs.rest.problem.ProblemException
import java.time.Duration
import java.time.OffsetDateTime

/**
 * [OneTimePasswordServiceImpl] 单测（D2/D3/D4/D6）：
 *
 * - 签发：无凭证行新建（带 hash + 24h 标记）、有则替换哈希并打标记；
 *   响应形状 {password, expires_at}，明文过策略且不落日志（类内无 logger）；
 * - 改密：标记缺失 / 过期 / 口令不匹配 / 成员不存在 → invalid_credentials 并计入
 *   登录失败锁定；新密码等于一次性密码 → PASSWORD_SAME_AS_OLD；策略不过 →
 *   PASSWORD_POLICY_VIOLATION；成功路径经 updatePassword 漏斗（D7 清标记）。
 *
 * @author UIAM Team
 */
class OneTimePasswordServiceImplTest {

    private val credentialStore = mock(CredentialRepository::class.java)
    private val credentialBaseService = mock(ICredentialBaseService::class.java)
    private val tenantService = mock(ITenantBaseService::class.java)
    private val membershipInternalService = mock(IMembershipInternalService::class.java)
    private val membershipRepository = mock(MembershipRepository::class.java)
    private val spaceService = mock(ISpaceService::class.java)
    private val spacePasswordPolicyService = mock(ISpacePasswordPolicyService::class.java)
    private val loginAttemptTracker = mock(ILoginAttemptTracker::class.java)

    private val service = OneTimePasswordServiceImpl(
        credentialStore,
        credentialBaseService,
        tenantService,
        membershipInternalService,
        membershipRepository,
        spaceService,
        spacePasswordPolicyService,
        loginAttemptTracker,
    )

    private val oneTimePlain = "OneTime#Passw0rd!"

    private fun bcryptHashOf(password: String): String =
        PasswordUtils.genHashPassword(password, CredentialBaseServiceImpl.PASSWORD_HASH_COST)

    private fun markerJson(validFor: Duration = Duration.ofHours(1)): String =
        OneTimePasswordMarkerCodec.write(
            OneTimePasswordMarker(
                issuedAt = OffsetDateTime.now(),
                expiresAt = OffsetDateTime.now().plus(validFor),
                issuedBy = "issuer-member-uuid",
                reason = "hr_issued",
            )
        )

    private fun credential(
        id: Long?,
        secretHash: String?,
        secretMetadata: String? = null,
    ) = CredentialEntity(
        id = id,
        uuid = id?.let { "cred-uuid-$it" },
        membershipId = 11L,
        tenantId = 1L,
        scopeType = CredentialEntity.SCOPE_TENANT,
        credentialType = CredentialEntity.TYPE_PASSWORD,
        identifier = "zhangsan",
        secretHash = secretHash,
        secretMetadata = secretMetadata,
        isPrimary = true,
        status = CredentialEntity.STATUS_ACTIVE,
    )

    private fun stubTenantAndMembership(
        membership: MembershipEntity? = MembershipEntity(
            id = 11L, uuid = "member-uuid-11", tenantId = 1L, username = "zhangsan",
        ),
        credential: CredentialEntity? = null,
    ) {
        `when`(tenantService.getByCode("tenant-a")).thenReturn(
            TenantResp(id = "tenant-uuid-a", internalId = 1L, code = "tenant-a", name = "A", status = 1)
        )
        `when`(membershipInternalService.getByIdentifierInTenant(1L, "zhangsan")).thenReturn(membership)
        `when`(credentialStore.findByMembershipId(11L, CredentialEntity.TYPE_PASSWORD)).thenReturn(credential)
        `when`(spaceService.getByCode(1L, "default")).thenReturn(space())
        `when`(spacePasswordPolicyService.getPolicy(anyOrNull<Long>())).thenAnswer {
            SpacePasswordPolicy.default()
        }
    }

    /** SpaceResp 构造器全字段兜底（仅测试关心的字段非空） */
    private fun space() = SpaceResp(
        id = "space-uuid-1", internalId = 9L, code = "default", name = "Default",
        tenantId = "tenant-uuid-a", internalTenantId = 1L, description = null,
        status = 1, createdAt = "", updatedAt = "",
    )

    // ================================ 签发（D2/D3/D4） ================================

    @Test
    fun `issuance on a member without a credential row inserts one with hash and a 24h marker`() {
        val insertedRows = mutableListOf<CredentialEntity>()
        `when`(credentialStore.insert(anyOrNull())).thenAnswer { inv ->
            insertedRows += inv.getArgument<CredentialEntity>(0)
            1
        }
        `when`(credentialStore.findByMembershipId(11L, CredentialEntity.TYPE_PASSWORD)).thenReturn(null)

        val resp = service.issueForMembership(11L, 1L, "zhangsan", issuedByMembershipUuid = "issuer-uuid")

        assertTrue(resp.password.isNotBlank(), "签发响应必须携带一次性明文（仅本次）")
        assertEquals(16, resp.password.length, "D3：一次性密码 16 位")
        assertTrue(
            SpacePasswordPolicy.default().validate(resp.password, "zhangsan").valid &&
                PasswordUtils.validatePassword(resp.password).isValid,
            "D3：生成结果必须过两套校验",
        )
        assertTrue(
            Duration.between(OffsetDateTime.now(), resp.expiresAt).abs().minus(Duration.ofHours(24)).seconds <= 5,
            "D4：有效期 24 小时",
        )

        val inserted = insertedRows.single()
        assertEquals(11L, inserted.membershipId)
        assertEquals(1L, inserted.tenantId)
        assertEquals("zhangsan", inserted.identifier)
        assertTrue(PasswordUtils.checkPassword(resp.password, inserted.secretHash), "落库 hash 必须与明文对应")
        val marker = OneTimePasswordMarkerCodec.read(inserted.secretMetadata)
        assertTrue(marker != null && !marker.isExpired(), "新建行必须带未过期一次性标记")
        assertEquals("issuer-uuid", marker?.issuedBy)
    }

    @Test
    fun `issuance on a member with an existing row replaces the hash and stamps the marker`() {
        val updatedRows = mutableListOf<CredentialEntity>()
        `when`(credentialStore.update(anyOrNull())).thenAnswer { inv ->
            updatedRows += inv.getArgument<CredentialEntity>(0)
            1
        }
        val existing = credential(400L, bcryptHashOf("Old#Passw0rd!"))
        `when`(credentialStore.findByMembershipId(11L, CredentialEntity.TYPE_PASSWORD)).thenReturn(existing)

        val resp = service.issueForMembership(11L, 1L, "zhangsan")

        verify(credentialStore, never()).insert(anyOrNull())
        val stored = updatedRows.single()
        // 哈希值本身绝不进断言消息（秘密卫生）：用 checkPassword 证明旧哈希被替换为
        // 新一次性口令的哈希（存量行原 hash 只对应 Old#Passw0rd!，随机 16 位新口令
        // 与其相等在统计上不可能）
        assertTrue(PasswordUtils.checkPassword(resp.password, stored.secretHash), "旧哈希被替换为新口令的哈希")
        assertTrue(!PasswordUtils.checkPassword("Old#Passw0rd!", stored.secretHash), "旧口令即刻失效")
        assertTrue(OneTimePasswordMarkerCodec.read(stored.secretMetadata) != null, "替换后必须打标记")
    }

    @Test
    fun `issuance over a revoked row replaces the credential as an active usable one`() {
        val updatedRows = mutableListOf<CredentialEntity>()
        `when`(credentialStore.update(anyOrNull())).thenAnswer { inv ->
            updatedRows += inv.getArgument<CredentialEntity>(0)
            1
        }
        // 存量行已被停用（status=revoked）且带软删时间——签发即替换，必须落为 ACTIVE 可用凭证
        val revoked = credential(400L, bcryptHashOf("Old#Passw0rd!")).apply {
            status = CredentialEntity.STATUS_REVOKED
            deletedAt = OffsetDateTime.now().minusHours(2)
        }
        `when`(credentialStore.findByMembershipId(11L, CredentialEntity.TYPE_PASSWORD)).thenReturn(revoked)

        val resp = service.issueForMembership(11L, 1L, "zhangsan")

        verify(credentialStore, never()).insert(anyOrNull())
        val stored = updatedRows.single()
        assertEquals(CredentialEntity.STATUS_ACTIVE, stored.status, "签发必须把存量行落为 ACTIVE（评审裁定：签发即替换）")
        assertEquals(null, stored.deletedAt, "签发必须清掉软删时间，isActive() 才真正成立")
        assertTrue(stored.isActive(), "替换后的凭证必须可用（isActive）")
        assertTrue(PasswordUtils.checkPassword(resp.password, stored.secretHash), "落库 hash 必须与新一次性口令对应")
        assertTrue(OneTimePasswordMarkerCodec.read(stored.secretMetadata) != null, "替换后必须打标记")
    }

    // ================================ 改密（D6） ================================

    @Test
    fun `change with a valid one-time password writes the new hash through the update funnel`() {
        val marked = credential(400L, bcryptHashOf(oneTimePlain), markerJson())
        stubTenantAndMembership(credential = marked)

        service.changePasswordWithOneTimePassword("tenant-a", "zhangsan", oneTimePlain, "Brand#New#Passw0rd!")

        verify(credentialBaseService).updatePassword(
            argThat { credentialId -> credentialId == "400" },
            argThat { newPassword -> newPassword == "Brand#New#Passw0rd!" },
        )
        verify(loginAttemptTracker, never()).loginFailed(any<String>())
    }

    @Test
    fun `change with a wrong one-time password is invalid_credentials and counts a login failure`() {
        val marked = credential(400L, bcryptHashOf(oneTimePlain), markerJson())
        stubTenantAndMembership(credential = marked)

        val ex = assertFailsWith<ProblemException> {
            service.changePasswordWithOneTimePassword("tenant-a", "zhangsan", "Wrong#Passw0rd!", "Brand#New#Passw0rd!")
        }

        assertEquals("invalid_credentials", ex.code)
        verify(loginAttemptTracker).loginFailed("zhangsan")
        verify(credentialBaseService, never()).updatePassword(any(), any())
    }

    @Test
    fun `change on a credential without the marker is invalid_credentials and counts a login failure`() {
        val unmarked = credential(400L, bcryptHashOf("Regular#Passw0rd!"))
        stubTenantAndMembership(credential = unmarked)

        val ex = assertFailsWith<ProblemException> {
            service.changePasswordWithOneTimePassword("tenant-a", "zhangsan", "Regular#Passw0rd!", "Brand#New#Passw0rd!")
        }

        assertEquals("invalid_credentials", ex.code, "无标记凭证走一次性改密必须统一答 invalid_credentials")
        verify(loginAttemptTracker).loginFailed("zhangsan")
        verify(credentialBaseService, never()).updatePassword(any(), any())
    }

    @Test
    fun `change with an expired marker is invalid_credentials and counts a login failure`() {
        val expired = credential(400L, bcryptHashOf(oneTimePlain), markerJson(Duration.ofMinutes(-1)))
        stubTenantAndMembership(credential = expired)

        val ex = assertFailsWith<ProblemException> {
            service.changePasswordWithOneTimePassword("tenant-a", "zhangsan", oneTimePlain, "Brand#New#Passw0rd!")
        }

        assertEquals("invalid_credentials", ex.code, "D4：过期标记改密同样答 invalid_credentials")
        verify(loginAttemptTracker).loginFailed("zhangsan")
    }

    @Test
    fun `change for an unknown identifier is invalid_credentials and counts a login failure`() {
        `when`(tenantService.getByCode("tenant-a")).thenReturn(
            TenantResp(id = "tenant-uuid-a", internalId = 1L, code = "tenant-a", name = "A", status = 1)
        )
        `when`(membershipInternalService.getByIdentifierInTenant(1L, "ghost")).thenReturn(null)
        `when`(membershipInternalService.getByTenantAndEmail(1L, "ghost")).thenReturn(null)
        `when`(membershipInternalService.getByTenantAndPhone(1L, "ghost")).thenReturn(null)

        val ex = assertFailsWith<ProblemException> {
            service.changePasswordWithOneTimePassword("tenant-a", "ghost", oneTimePlain, "Brand#New#Passw0rd!")
        }

        assertEquals("invalid_credentials", ex.code)
        verify(loginAttemptTracker).loginFailed("ghost")
    }

    @Test
    fun `new password equal to the one-time password is rejected`() {
        val marked = credential(400L, bcryptHashOf(oneTimePlain), markerJson())
        stubTenantAndMembership(credential = marked)

        val ex = assertFailsWith<ProblemException> {
            service.changePasswordWithOneTimePassword("tenant-a", "zhangsan", oneTimePlain, oneTimePlain)
        }

        assertEquals("password_same_as_old", ex.code, "D6：新密码不得等于一次性密码")
        verify(credentialBaseService, never()).updatePassword(any(), any())
    }

    @Test
    fun `new password violating the space policy is rejected with password_policy_violation`() {
        val marked = credential(400L, bcryptHashOf(oneTimePlain), markerJson())
        stubTenantAndMembership(credential = marked)

        val ex = assertFailsWith<ProblemException> {
            service.changePasswordWithOneTimePassword("tenant-a", "zhangsan", oneTimePlain, "short")
        }

        assertEquals("password_policy_violation", ex.code)
        verify(credentialBaseService, never()).updatePassword(any(), any())
    }

    // ================================ tenant_code 缺省（托管登录页） ================================

    /** 空候选：identifier 在任何租户都不存在 */
    private fun stubNoCandidates(identifier: String) {
        `when`(membershipRepository.listMembershipsByUsername(identifier)).thenReturn(emptyList())
        `when`(membershipRepository.listMembershipsByEmail(identifier)).thenReturn(emptyList())
        `when`(membershipRepository.listMembershipsByPhone(identifier)).thenReturn(emptyList())
    }

    @Test
    fun `change without tenant_code and a single candidate member proceeds`() {
        val marked = credential(400L, bcryptHashOf(oneTimePlain), markerJson())
        `when`(credentialStore.findByMembershipId(11L, CredentialEntity.TYPE_PASSWORD)).thenReturn(marked)
        val membership = MembershipEntity(
            id = 11L, uuid = "member-uuid-11", tenantId = 1L, username = "zhangsan", status = 1,
        )
        `when`(membershipRepository.listMembershipsByUsername("zhangsan")).thenReturn(listOf(membership))
        `when`(membershipRepository.listMembershipsByEmail("zhangsan")).thenReturn(emptyList())
        `when`(membershipRepository.listMembershipsByPhone("zhangsan")).thenReturn(emptyList())
        `when`(tenantService.getById(1L)).thenReturn(
            TenantResp(id = "tenant-uuid-a", internalId = 1L, code = "tenant-a", name = "A", status = 1)
        )
        `when`(spaceService.getByCode(1L, "default")).thenReturn(space())
        `when`(spacePasswordPolicyService.getPolicy(anyOrNull<Long>())).thenAnswer { SpacePasswordPolicy.default() }

        service.changePasswordWithOneTimePassword(null, "zhangsan", oneTimePlain, "Brand#New#Passw0rd!")

        verify(credentialBaseService).updatePassword(
            argThat { credentialId -> credentialId == "400" },
            argThat { newPassword -> newPassword == "Brand#New#Passw0rd!" },
        )
        verify(loginAttemptTracker, never()).loginFailed(any<String>())
    }

    @Test
    fun `change without tenant_code and candidates in several tenants asks for tenant_code`() {
        val memberA = MembershipEntity(id = 11L, uuid = "m-11", tenantId = 1L, username = "zhangsan", status = 1)
        val memberB = MembershipEntity(id = 12L, uuid = "m-12", tenantId = 2L, username = "zhangsan", status = 1)
        `when`(membershipRepository.listMembershipsByUsername("zhangsan")).thenReturn(listOf(memberA, memberB))
        `when`(membershipRepository.listMembershipsByEmail("zhangsan")).thenReturn(emptyList())
        `when`(membershipRepository.listMembershipsByPhone("zhangsan")).thenReturn(emptyList())
        `when`(tenantService.getById(1L)).thenReturn(
            TenantResp(id = "tenant-uuid-a", internalId = 1L, code = "tenant-a", name = "A", status = 1)
        )
        `when`(tenantService.getById(2L)).thenReturn(
            TenantResp(id = "tenant-uuid-b", internalId = 2L, code = "tenant-b", name = "B", status = 1)
        )

        val ex = assertFailsWith<ProblemException> {
            service.changePasswordWithOneTimePassword(null, "zhangsan", oneTimePlain, "Brand#New#Passw0rd!")
        }

        assertEquals("validation_error", ex.code, "多租户同名标识必须要求补 tenant_code")
        assertTrue(
            ex.message?.contains("tenant_code") ?: false,
            "detail 必须指明要提供 tenant_code，实际=${ex.message}",
        )
        verify(loginAttemptTracker, never()).loginFailed(any<String>())
        verify(credentialBaseService, never()).updatePassword(any(), any())
    }

    @Test
    fun `change without tenant_code and no candidates is invalid_credentials and counts a login failure`() {
        stubNoCandidates("ghost")

        val ex = assertFailsWith<ProblemException> {
            service.changePasswordWithOneTimePassword(null, "ghost", oneTimePlain, "Brand#New#Passw0rd!")
        }

        assertEquals("invalid_credentials", ex.code, "无候选必须答 invalid_credentials（防枚举）")
        verify(loginAttemptTracker).loginFailed("ghost")
        verify(credentialBaseService, never()).updatePassword(any(), any())
    }
}
