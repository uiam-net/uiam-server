package net.uiam.authn.service.impl

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.Mockito.`when`
import org.mockito.Mockito.mock
import org.mockito.Mockito.verify
import org.mockito.Mockito.verifyNoInteractions
import org.springframework.http.HttpStatus
import net.uiam.authn.domain.req.IdentityLoginReq
import net.uiam.authn.service.IApplicationService
import net.uiam.authn.service.ICaptchaService
import net.uiam.authn.service.ICredentialBaseService
import net.uiam.authn.service.IIdentityLoginService
import net.uiam.authn.service.IMfaService
import net.uiam.authn.service.MfaPendingTokenService
import net.uiam.authn.service.TenantSelectionTokenService
import net.uiam.authn.tracker.RedisLoginAttemptTracker
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.resp.MembershipResp
import net.uiam.core.domain.resp.TenantResp
import net.uiam.core.exception.throwError
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.repository.TenantRepository
import net.uiam.core.service.identity.IMembershipBaseService
import net.uiam.core.service.identity.IMembershipInternalService
import net.uiam.core.service.system.ITenantBaseService
import net.uiam.authn.service.ITokenService
import net.uiam.core.service.user.ISpaceService
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * 多租户登录选择流程单测（纯 Mockito）。
 *
 * 覆盖 integration-scenarios/003 的关键契约：
 * - 未指定租户 + 多租户命中且密码通过 → requiresTenantSelection + selectionToken；
 * - 密码全部不通过 → 记失败 + INVALID_CREDENTIALS（selectionToken 不下发）；
 * - 单租户命中 → 不出现选择页，直接登录；
 * - selectionToken 免密选择：候选集合外租户被拒；标识符不匹配被拒。
 */
class IdentityLoginSelectionTest {

    private val tenantService: ITenantBaseService = mock(ITenantBaseService::class.java)
    private val membershipBaseService: IMembershipBaseService = mock(IMembershipBaseService::class.java)
    private val membershipInternalService: IMembershipInternalService = mock(IMembershipInternalService::class.java)
    private val credentialService: ICredentialBaseService = mock(ICredentialBaseService::class.java)
    private val tokenService: ITokenService = mock(ITokenService::class.java)
    private val loginAttemptTracker: RedisLoginAttemptTracker = mock(RedisLoginAttemptTracker::class.java)
    private val captchaService: ICaptchaService = mock(ICaptchaService::class.java)
    private val spaceService: ISpaceService = mock(ISpaceService::class.java)
    private val applicationService: IApplicationService = mock(IApplicationService::class.java)
    private val mfaService: IMfaService = mock(IMfaService::class.java)
    private val mfaPendingTokenService: MfaPendingTokenService = mock(MfaPendingTokenService::class.java)
    private val tenantSelectionTokenService: TenantSelectionTokenService = mock(TenantSelectionTokenService::class.java)
    private val membershipRepository: MembershipRepository = mock(MembershipRepository::class.java)
    private val tenantRepository: TenantRepository = mock(TenantRepository::class.java)

    // Task 8 抽取：跨租户候选发现组件（以同一批 mock 装配真实实现，随登录流程一并覆盖）
    private val crossTenantCredentialDiscovery = CrossTenantCredentialDiscovery(
        membershipRepository, tenantService, credentialService, loginAttemptTracker
    )

    private val service: IIdentityLoginService = IdentityLoginServiceImpl(
        tenantService, membershipBaseService, membershipInternalService, credentialService,
        tokenService, loginAttemptTracker, captchaService, spaceService, applicationService,
        mfaService, mfaPendingTokenService, tenantSelectionTokenService,
        membershipRepository, tenantRepository,
        org.mockito.Mockito.mock(net.uiam.authn.service.ILoginAttemptService::class.java),
        net.uiam.authn.config.LoginSecurityProperties(),
        org.mockito.Mockito.mock(org.springframework.data.redis.core.RedisTemplate::class.java)
            as org.springframework.data.redis.core.RedisTemplate<String, String>,
        org.mockito.Mockito.mock(org.springframework.context.ApplicationEventPublisher::class.java),
        org.mockito.Mockito.mock(net.uiam.authn.security.IpBlacklistGuard::class.java),
        crossTenantCredentialDiscovery
    )

    private val identifier = "13800000000"
    private val password = "secret-pass"

    @BeforeEach
    fun setUp() {
        net.uiam.core.context.RequestContext.clear()
        `when`(loginAttemptTracker.isLocked(org.mockito.ArgumentMatchers.anyString())).thenReturn(false)
    }

    @AfterEach
    fun tearDown() {
        net.uiam.core.context.RequestContext.clear()
    }

    private fun membershipEntity(id: Long, tenantId: Long, username: String = identifier) =
        MembershipEntity(id = id, uuid = "uuid-$id", tenantId = tenantId, spaceId = 0L, username = username, status = 1)

    private fun tenantResp(id: Long, code: String) = TenantResp(
        id = "tenant-uuid-$id", internalId = id, code = code, name = "Tenant $code", status = 1
    )

    private fun membershipResp(entity: MembershipEntity) = MembershipResp(
        id = entity.uuid, internalId = entity.id,
        tenantId = "tenant-uuid-${entity.tenantId}", internalTenantId = entity.tenantId,
        spaceId = null, internalSpaceId = entity.spaceId,
        username = entity.username, memberType = "STANDARD", status = 1,
        isPrimary = false, identityId = null, internalIdentityId = null,
        displayName = null, email = null, phone = identifier,
        avatarUrl = null, contractStart = null, contractEnd = null,
        createdAt = null, updatedAt = null
    )

    private fun loginReq() = IdentityLoginReq(identifier = identifier, password = password, tenantCode = null)

    @Test
    fun `multi-tenant login with verified password enters selection state`() {
        val mA = membershipEntity(501L, 10L)
        val mB = membershipEntity(502L, 20L)
        `when`(membershipRepository.listMembershipsByUsername(identifier)).thenReturn(listOf(mA, mB))
        `when`(membershipRepository.listMembershipsByEmail(identifier)).thenReturn(emptyList())
        `when`(membershipRepository.listMembershipsByPhone(identifier)).thenReturn(emptyList())
        `when`(tenantService.getById(10L)).thenReturn(tenantResp(10L, "crm-40101"))
        `when`(tenantService.getById(20L)).thenReturn(tenantResp(20L, "crm-40001"))
        `when`(credentialService.verifyPasswordAcrossMemberships(listOf(501L, 502L), password))
            .thenReturn(listOf(501L, 502L))
        `when`(tenantSelectionTokenService.createSelectionToken(identifier, listOf("crm-40101", "crm-40001")))
            .thenReturn("sel-token")

        val resp = service.login(loginReq())

        assertTrue(resp.requiresTenantSelection)
        assertEquals("sel-token", resp.selectionToken)
        assertEquals(listOf("crm-40101", "crm-40001"), resp.availableTenants?.map { it.code })
        // 密码通过即清失败计数；不签发 token
        verify(loginAttemptTracker).loginSucceeded(identifier)
        verifyNoInteractions(tokenService)
    }

    @Test
    fun `password mismatch records failure and never issues selection token`() {
        val mA = membershipEntity(501L, 10L)
        `when`(membershipRepository.listMembershipsByUsername(identifier)).thenReturn(listOf(mA))
        `when`(membershipRepository.listMembershipsByEmail(identifier)).thenReturn(emptyList())
        `when`(membershipRepository.listMembershipsByPhone(identifier)).thenReturn(emptyList())
        `when`(tenantService.getById(10L)).thenReturn(tenantResp(10L, "crm-40101"))
        `when`(credentialService.verifyPasswordAcrossMemberships(listOf(501L), password))
            .thenReturn(emptyList())

        val exception = assertThrows(ProblemException::class.java) { service.login(loginReq()) }

        verify(loginAttemptTracker).loginFailed(identifier)
        verifyNoInteractions(tenantSelectionTokenService)
        verifyNoInteractions(tokenService)
        assertTrue(exception.message!!.contains("密码"), exception.message)
    }

    @Test
    fun `single-tenant hit logs in directly without selection page`() {
        val mA = membershipEntity(501L, 10L)
        `when`(membershipRepository.listMembershipsByUsername(identifier)).thenReturn(listOf(mA))
        `when`(membershipRepository.listMembershipsByEmail(identifier)).thenReturn(emptyList())
        `when`(membershipRepository.listMembershipsByPhone(identifier)).thenReturn(emptyList())
        `when`(tenantService.getById(10L)).thenReturn(tenantResp(10L, "crm-40101"))
        `when`(credentialService.verifyPasswordAcrossMemberships(listOf(501L), password))
            .thenReturn(listOf(501L))
        `when`(membershipBaseService.getById(501L)).thenReturn(membershipResp(mA))
        `when`(tokenService.generateToken(
            userId = 501L,
            username = identifier,
            tenantCode = "crm-40101",
            tenantId = 10L,
            tenantName = "Tenant crm-40101",
            clientId = "crm-40101-login-client",
            // performLogin 现恒传 extraClaims（fixture 的 identityId=null → 空 map）
            extraClaims = emptyMap()
        )).thenReturn(net.uiam.authn.domain.resp.AuthTokenResp(accessToken = "at", expiresIn = 3600, refreshToken = "rt"))

        val resp = service.login(loginReq())

        assertEquals(false, resp.requiresTenantSelection)
        assertEquals("at", resp.accessToken)
        verifyNoInteractions(tenantSelectionTokenService)
    }

    @Test
    fun `selection token login rejects tenant outside candidate set`() {
        `when`(tenantSelectionTokenService.consumeSelectionToken("sel-token", identifier))
            .thenReturn(setOf("crm-40101"))

        val exception = assertThrows(ProblemException::class.java) {
            service.loginWithSelectionToken("sel-token", identifier, "crm-99999", null)
        }
        assertTrue(exception.message!!.contains("候选"), exception.message)
    }

    @Test
    fun `selection token login rejects identifier mismatch`() {
        `when`(tenantSelectionTokenService.consumeSelectionToken("sel-token", identifier)).thenReturn(null)

        assertThrows(ProblemException::class.java) {
            service.loginWithSelectionToken("sel-token", identifier, "crm-40101", null)
        }
    }
}
