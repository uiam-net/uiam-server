package net.uiam.authn.service.impl

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import net.uiam.authn.domain.entity.CredentialEntity
import net.uiam.authn.repository.CredentialRepository
import net.uiam.authz.domain.resp.RoleResp
import net.uiam.authz.repository.RoleRepository
import net.uiam.authz.service.IPermissionService
import net.uiam.core.domain.entity.IdentityEntity
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.entity.TenantEntity
import net.uiam.core.repository.IdentityRepository
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.repository.TenantRepository
import java.security.MessageDigest
import java.time.OffsetDateTime

/**
 * [PersonalApiKeyServiceImpl.introspectApiKey] 测试（integration-scenarios 044）。
 *
 * 纯 Mockito 单测：sk- 校验 + 新增的主体/租户状态检查 + acme 构造
 * LoginUserContext 所需字段（username/identifier/tenantCode/effectiveRoleIds/createdBy）。
 */
class PersonalApiKeyIntrospectTest {

    private val credentialStore = mock(CredentialRepository::class.java)
    private val membershipRepository = mock(MembershipRepository::class.java)
    private val identityRepository = mock(IdentityRepository::class.java)
    private val tenantRepository = mock(TenantRepository::class.java)
    private val roleRepository = mock(RoleRepository::class.java)
    private val permissionService = mock(IPermissionService::class.java)

    private lateinit var service: PersonalApiKeyServiceImpl

    private val rawKey = "sk-proj-testkey123"
    private val keyHash = sha256Hex(rawKey)

    @BeforeEach
    fun setUp() {
        service = PersonalApiKeyServiceImpl(
            credentialStore = credentialStore,
            membershipRepository = membershipRepository,
            identityRepository = identityRepository,
            tenantRepository = tenantRepository,
            roleRepository = roleRepository,
            permissionService = permissionService
        )
    }

    private fun sha256Hex(input: String): String =
        MessageDigest.getInstance("SHA-256")
            .digest(input.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }

    private fun activeCredential(metadata: String = """{"name":"lexcorp-cli","role_scope":"full"}"""): CredentialEntity =
        CredentialEntity().apply {
            id = 1L
            uuid = "cred-uuid-1"
            membershipId = 50L
            tenantId = 10L
            credentialType = CredentialEntity.TYPE_PERSONAL_API_KEY
            identifier = keyHash
            secretMetadata = metadata
            status = CredentialEntity.STATUS_ACTIVE
            createdBy = 60L
        }

    private fun membership(
        id: Long,
        username: String,
        status: Int = MembershipEntity.STATUS_ACTIVE,
        identityId: Long? = null
    ): MembershipEntity =
        MembershipEntity(id = id, uuid = "m-$id", tenantId = 10L, username = username, status = status, identityId = identityId)

    private fun tenant(status: Int = 1, expireTime: OffsetDateTime? = null): TenantEntity =
        TenantEntity(id = 10L, uuid = "t-10", code = "crm-1001", name = "CRM 租户", status = status, expireTime = expireTime)

    private fun stubHappyPath(cred: CredentialEntity = activeCredential()) {
        `when`(credentialStore.listActiveApiKeys()).thenReturn(listOf(cred))
        `when`(membershipRepository.findMembershipById(60L)).thenReturn(membership(60L, "alice", status = MembershipEntity.STATUS_ACTIVE))
        `when`(membershipRepository.findMembershipById(50L)).thenReturn(membership(50L, "sa-shared"))
        `when`(tenantRepository.findTenantById(10L)).thenReturn(tenant())
    }

    @Test
    fun `unknown key returns inactive`() {
        `when`(credentialStore.listActiveApiKeys()).thenReturn(emptyList())

        val resp = service.introspectApiKey(rawKey)

        assertFalse(resp.active)
    }

    @Test
    fun `happy path exposes LoginUserContext fields`() {
        stubHappyPath()
        `when`(permissionService.getUserEffectiveRoles(50L)).thenReturn(
            listOf(
                RoleResp(
                    id = "role-uuid-1", tenantId = "t-10",
                    name = "CRM 只读", code = "crm_readonly", type = "CUSTOM",
                    status = 1, sort = null, dataScope = null, dataScopeOrgIds = null,
                    isDefault = false, description = null, remark = null, createdAt = null
                )
            )
        )

        val resp = service.introspectApiKey(rawKey)

        assertTrue(resp.active)
        assertEquals("crm-1001", resp.tenantCode, "资源方侧 enterpriseId 映射依赖 tenantCode")
        assertEquals("alice", resp.username)
        assertEquals("alice", resp.identifier, "无手机号/邮箱时回退用户名")
        assertEquals("m-60", resp.createdBy)
        assertEquals(listOf("role-uuid-1"), resp.effectiveRoleIds, "full 模式必须展开有效角色")
        assertEquals("lexcorp-cli", resp.name)
    }

    @Test
    fun `identifier prefers phone then email`() {
        stubHappyPath()
        `when`(membershipRepository.findMembershipById(60L)).thenReturn(
            MembershipEntity(
                id = 60L, uuid = "m-60", tenantId = 10L, username = "alice",
                phone = "13800138000", email = "alice@example.com"
            )
        )

        val resp = service.introspectApiKey(rawKey)

        assertEquals("13800138000", resp.identifier)
    }

    @Test
    fun `custom scope keeps metadata role ids as effective roles`() {
        val cred = activeCredential(metadata = """{"name":"lexcorp-cli","role_scope":"custom","role_ids":"role-a,role-b"}""")
        stubHappyPath(cred)

        val resp = service.introspectApiKey(rawKey)

        assertTrue(resp.active)
        assertEquals(listOf("role-a", "role-b"), resp.roleIds)
        assertEquals(listOf("role-a", "role-b"), resp.effectiveRoleIds, "custom 模式 effectiveRoleIds = 自定义集合")
    }

    @Test
    fun `disabled creator membership forces inactive`() {
        stubHappyPath()
        `when`(membershipRepository.findMembershipById(60L)).thenReturn(
            membership(60L, "alice", status = MembershipEntity.STATUS_DISABLED)
        )

        assertFalse(service.introspectApiKey(rawKey).active)
    }

    @Test
    fun `disabled subject membership forces inactive`() {
        stubHappyPath()
        `when`(membershipRepository.findMembershipById(50L)).thenReturn(
            membership(50L, "sa-shared", status = MembershipEntity.STATUS_DISABLED)
        )

        assertFalse(service.introspectApiKey(rawKey).active)
    }

    @Test
    fun `disabled tenant forces inactive`() {
        stubHappyPath()
        `when`(tenantRepository.findTenantById(10L)).thenReturn(tenant(status = 0))

        assertFalse(service.introspectApiKey(rawKey).active)
    }

    @Test
    fun `expired tenant forces inactive`() {
        stubHappyPath()
        `when`(tenantRepository.findTenantById(10L)).thenReturn(
            tenant(expireTime = OffsetDateTime.now().minusDays(1))
        )

        assertFalse(service.introspectApiKey(rawKey).active)
    }

    @Test
    fun `missing membership forces inactive`() {
        `when`(credentialStore.listActiveApiKeys()).thenReturn(listOf(activeCredential()))
        `when`(membershipRepository.findMembershipById(60L)).thenReturn(membership(60L, "alice"))
        `when`(membershipRepository.findMembershipById(50L)).thenReturn(null)
        `when`(tenantRepository.findTenantById(10L)).thenReturn(tenant())

        val resp = service.introspectApiKey(rawKey)

        assertFalse(resp.active)
        assertNull(resp.keyId, "inactive 响应不应携带治理信息")
    }

    // ---- Task 9：getApiKeyLiveStatus（PDP 实时吊销门禁的协作方查询）----

    /** 按 uuid 直查路径的凭证桩（findActiveApiKeyByUuid 命中 cred-uuid-1）。 */
    private fun stubLiveCredential(metadata: String = """{"name":"lexcorp-cli","role_scope":"full"}"""): CredentialEntity {
        val cred = activeCredential(metadata)
        `when`(credentialStore.findActiveApiKeyByUuid("cred-uuid-1")).thenReturn(cred)
        `when`(membershipRepository.findMembershipById(60L)).thenReturn(membership(60L, "alice"))
        `when`(membershipRepository.findMembershipById(50L)).thenReturn(membership(50L, "sa-shared"))
        `when`(tenantRepository.findTenantById(10L)).thenReturn(tenant())
        return cred
    }

    @Test
    fun `live status unknown uuid returns null`() {
        `when`(credentialStore.findActiveApiKeyByUuid("ghost")).thenReturn(null)

        assertNull(service.getApiKeyLiveStatus("ghost"), "查无此 key → null（与 inactive 区分）")
    }

    @Test
    fun `live status happy path full scope expands effective roles`() {
        stubLiveCredential()
        `when`(permissionService.getUserEffectiveRoles(50L)).thenReturn(
            listOf(
                RoleResp(
                    id = "role-uuid-1", tenantId = "t-10",
                    name = "CRM 只读", code = "crm_readonly", type = "CUSTOM",
                    status = 1, sort = null, dataScope = null, dataScopeOrgIds = null,
                    isDefault = false, description = null, remark = null, createdAt = null
                )
            )
        )

        val live = service.getApiKeyLiveStatus("cred-uuid-1")

        assertTrue(live!!.active)
        assertEquals("full", live.roleScope)
        assertEquals(listOf("role-uuid-1"), live.effectiveRoleIds, "full 模式展开所属 membership 有效角色")
    }

    @Test
    fun `live status custom scope keeps metadata roles`() {
        stubLiveCredential(metadata = """{"name":"lexcorp-cli","role_scope":"custom","role_ids":"role-a,role-b"}""")

        val live = service.getApiKeyLiveStatus("cred-uuid-1")

        assertTrue(live!!.active)
        assertEquals("custom", live.roleScope)
        assertEquals(listOf("role-a", "role-b"), live.effectiveRoleIds)
    }

    @Test
    fun `live status revoked key forces inactive`() {
        val cred = stubLiveCredential()
        cred.status = CredentialEntity.STATUS_REVOKED

        val live = service.getApiKeyLiveStatus("cred-uuid-1")

        assertFalse(live!!.active)
        assertNull(live.roleScope, "inactive 状态不携带治理信息")
        assertTrue(live.effectiveRoleIds.isEmpty())
    }

    @Test
    fun `live status disabled subject membership forces inactive`() {
        stubLiveCredential()
        `when`(membershipRepository.findMembershipById(50L)).thenReturn(
            membership(50L, "sa-shared", status = MembershipEntity.STATUS_DISABLED)
        )

        assertFalse(service.getApiKeyLiveStatus("cred-uuid-1")!!.active)
    }

    @Test
    fun `live status expired key forces inactive`() {
        val cred = stubLiveCredential()
        cred.expiresAt = OffsetDateTime.now().minusDays(1)

        assertFalse(service.getApiKeyLiveStatus("cred-uuid-1")!!.active)
    }

    // ---- Task 11：introspect 身份锚点补齐（identity_uuid + status，纯加法不改既有键）----

    @Test
    fun `introspect exposes identity uuid and active status`() {
        stubHappyPath()
        `when`(membershipRepository.findMembershipById(50L)).thenReturn(
            membership(50L, "alice-member", identityId = 500L)
        )
        `when`(identityRepository.findIdentityById(500L)).thenReturn(
            IdentityEntity(id = 500L, uuid = "id-uuid-500")
        )

        val activeResp = service.introspectApiKey(rawKey)

        assertTrue(activeResp.active)
        assertEquals("id-uuid-500", activeResp.identityUuid, "active=true 响应必须暴露 membership.identityId 解析出的 identity_uuid")
        assertEquals("active", activeResp.status, "active=true 响应 status 必须为 active")

        // active=false 响应两字段必须为 null
        `when`(credentialStore.listActiveApiKeys()).thenReturn(emptyList())
        val inactiveResp = service.introspectApiKey(rawKey)

        assertFalse(inactiveResp.active)
        assertNull(inactiveResp.identityUuid, "active=false 响应 identity_uuid 必须为 null")
        assertNull(inactiveResp.status, "active=false 响应 status 必须为 null")
    }

    @Test
    fun `introspect returns null identity uuid when membership has no identity`() {
        stubHappyPath()

        val resp = service.introspectApiKey(rawKey)

        assertTrue(resp.active)
        assertNull(resp.identityUuid, "无自然人关联的服务账号 membership 应返回 identity_uuid=null")
        assertEquals("active", resp.status)
    }

    @Test
    fun `introspect returns null identity uuid when identity is soft deleted`() {
        stubHappyPath()
        `when`(membershipRepository.findMembershipById(50L)).thenReturn(
            membership(50L, "alice-member", identityId = 500L)
        )
        `when`(identityRepository.findIdentityById(500L)).thenReturn(
            IdentityEntity(id = 500L, uuid = "id-uuid-500", deletedAt = OffsetDateTime.now())
        )

        val resp = service.introspectApiKey(rawKey)

        assertTrue(resp.active)
        assertNull(resp.identityUuid, "已软删的自然人身份不得再通过 introspect 暴露 identity_uuid")
        assertEquals("active", resp.status)
    }
}
