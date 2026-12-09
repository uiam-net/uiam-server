package net.uiam.authn.service.impl

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.Mockito.any
import org.mockito.Mockito.eq
import org.mockito.Mockito.mock
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.jwt.JwtDecoder
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType
import net.uiam.authn.controller.AuthController
import net.uiam.authn.controller.user.UserContextController
import net.uiam.authn.domain.enums.MfaTypeEnum
import net.uiam.authn.domain.req.IdentityLoginReq
import net.uiam.authn.domain.req.SwitchContextReq
import net.uiam.authn.domain.resp.AuthTokenResp
import net.uiam.authn.domain.resp.MfaVerifyResp
import net.uiam.authn.service.IApplicationService
import net.uiam.authn.service.ICaptchaService
import net.uiam.authn.service.ICredentialBaseService
import net.uiam.authn.service.IIdentityLoginService
import net.uiam.authn.service.IMfaService
import net.uiam.authn.service.ISessionManagementService
import net.uiam.authn.service.ITokenBlacklistService
import net.uiam.authn.service.ITokenRevocationService
import net.uiam.authn.service.IUserSessionService
import net.uiam.authn.service.MfaLoginContext
import net.uiam.authn.service.MfaPendingTokenService
import net.uiam.authn.service.ITokenService
import net.uiam.authn.service.TenantSelectionTokenService
import net.uiam.authn.support.CurrentUserHelper
import net.uiam.authn.support.UserCurrentContext
import net.uiam.authn.tracker.RedisLoginAttemptTracker
import net.uiam.core.domain.entity.IdentityEntity
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.entity.SpaceEntity
import net.uiam.core.domain.resp.MembershipResp
import net.uiam.core.domain.resp.TenantResp
import net.uiam.core.repository.IdentityRepository
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.repository.SpaceRepository
import net.uiam.core.repository.TenantRepository
import net.uiam.core.service.identity.IIdentityInternalService
import net.uiam.core.service.identity.IMembershipBaseService
import net.uiam.core.service.identity.IMembershipInternalService
import net.uiam.core.service.system.ITenantBaseService
import net.uiam.core.service.user.ISpaceService
import java.time.Instant

/**
 * 人类登录 token 全路径必须携带 identity_uuid claim（task-1，spec §4）。
 *
 * 断言边界说明：本模块既有登录测试均为纯 Mockito 单测（无 Spring 上下文/真实签名密钥），
 * 因此本测试在 `ITokenService.generateToken` 的 extraClaims 参数处断言——该管道
 * （generateToken → Authentication.details → JwtTokenCustomizerConfig.applySocialClaims）
 * 已把 details 中的键 1:1 发为 JWT claim（社交登录路径已验证），等价于解码 access token
 * 后断言 claims["identity_uuid"]。
 *
 * identity uuid 取值锚点（uuid-only 铁律）：
 * - MembershipResp.identityId 即 identity 的 uuid（MembershipBaseServiceImpl.toResp:
 *   identityId = resolveIdentityUuid(entity.identityId) = IdentityEntity.uuid）；
 * - Entity 路径（switchTenant 手持 MembershipEntity）经
 *   identityId(Long) → IIdentityInternalService.getEntityById(...)?.uuid 解析。
 *
 * 覆盖四条人类签发路径：密码登录（performLogin）、MFA 二次验证（verifyMfa）、
 * 会话内切换企业（switchTenant）、用户端租户/空间上下文切换（UserContextController.switchContext）。
 */
class IdentityUuidClaimTest {

    private val identityUuid = "0198c0de-0000-7000-8000-000000000500"
    private val identifier = "13800000000"
    private val password = "secret-pass"

    // ---------- 密码登录（performLogin） ----------
    private val loginTenantService: ITenantBaseService = mock(ITenantBaseService::class.java)
    private val loginMembershipBaseService: IMembershipBaseService = mock(IMembershipBaseService::class.java)
    private val loginMembershipInternalService: IMembershipInternalService = mock(IMembershipInternalService::class.java)
    private val loginCredentialService: ICredentialBaseService = mock(ICredentialBaseService::class.java)
    private val loginTokenService: ITokenService = mock(ITokenService::class.java)
    private val loginAttemptTracker: RedisLoginAttemptTracker = mock(RedisLoginAttemptTracker::class.java)
    private val loginMembershipRepository: MembershipRepository = mock(MembershipRepository::class.java)
    private val loginService: IIdentityLoginService = IdentityLoginServiceImpl(
        tenantService = loginTenantService,
        membershipBaseService = loginMembershipBaseService,
        membershipInternalService = loginMembershipInternalService,
        credentialService = loginCredentialService,
        tokenService = loginTokenService,
        loginAttemptTracker = loginAttemptTracker,
        captchaService = mock(ICaptchaService::class.java),
        spaceService = mock(ISpaceService::class.java),
        applicationService = mock(IApplicationService::class.java),
        mfaService = mock(IMfaService::class.java),
        mfaPendingTokenService = mock(MfaPendingTokenService::class.java),
        tenantSelectionTokenService = mock(TenantSelectionTokenService::class.java),
        membershipRepository = loginMembershipRepository,
        tenantRepository = mock(TenantRepository::class.java),
        loginAttemptService = mock(net.uiam.authn.service.ILoginAttemptService::class.java),
        loginSecurityProperties = net.uiam.authn.config.LoginSecurityProperties(),
        stringRedisTemplate = mock(org.springframework.data.redis.core.RedisTemplate::class.java)
            as org.springframework.data.redis.core.RedisTemplate<String, String>,
        org.mockito.Mockito.mock(org.springframework.context.ApplicationEventPublisher::class.java),
        org.mockito.Mockito.mock(net.uiam.authn.security.IpBlacklistGuard::class.java),
        // Task 8 抽取：跨租户候选发现组件（以同一批 mock 装配真实实现，随登录流程一并覆盖）
        crossTenantCredentialDiscovery = CrossTenantCredentialDiscovery(
            loginMembershipRepository, loginTenantService, loginCredentialService, loginAttemptTracker
        )
    )

    // ---------- MFA 二次验证（verifyMfa） ----------
    private val controllerMembershipBaseService: IMembershipBaseService = mock(IMembershipBaseService::class.java)
    private val controllerMfaService: IMfaService = mock(IMfaService::class.java)
    private val controllerMfaPendingTokenService: MfaPendingTokenService = mock(MfaPendingTokenService::class.java)
    private val controllerTokenService: ITokenService = mock(ITokenService::class.java)
    private val controller = AuthController(
        identityLoginService = mock(IIdentityLoginService::class.java),
        tokenService = controllerTokenService,
        sessionManagementService = mock(ISessionManagementService::class.java),
        tokenRevocationService = mock(ITokenRevocationService::class.java),
        userSessionService = mock(IUserSessionService::class.java),
        membershipBaseService = controllerMembershipBaseService,
        mfaService = controllerMfaService,
        mfaPendingTokenService = controllerMfaPendingTokenService,
        tenantSwitchService = mock(TenantSwitchService::class.java),
        permissionContext = mock(net.uiam.authz.security.PermissionContext::class.java),
        loginSecurityProperties = net.uiam.authn.config.LoginSecurityProperties()
    )

    // ---------- 会话内切换企业（switchTenant） ----------
    private val switchJwtDecoder = mock(JwtDecoder::class.java)
    private val switchTokenService: ITokenService = mock(ITokenService::class.java)
    private val switchTokenBlacklistService = mock(ITokenBlacklistService::class.java)
    private val switchAuthorizationService = mock(OAuth2AuthorizationService::class.java)
    private val switchMembershipRepository = mock(MembershipRepository::class.java)
    private val switchTenantRepository = mock(TenantRepository::class.java)
    private val switchIdentityInternalService = mock(IIdentityInternalService::class.java)
    private val switchService = TenantSwitchService(
        jwtDecoder = switchJwtDecoder,
        tokenService = switchTokenService,
        tokenBlacklistService = switchTokenBlacklistService,
        authorizationService = switchAuthorizationService,
        membershipRepository = switchMembershipRepository,
        tenantRepository = switchTenantRepository,
        identityInternalService = switchIdentityInternalService
    )

    // ---------- 用户端上下文切换（UserContextController.switchContext） ----------
    private val ctxCurrentUserHelper: CurrentUserHelper = mock(CurrentUserHelper::class.java)
    private val ctxMembershipRepository = mock(MembershipRepository::class.java)
    private val ctxTenantRepository = mock(TenantRepository::class.java)
    private val ctxSpaceRepository = mock(SpaceRepository::class.java)
    private val ctxIdentityRepository = mock(IdentityRepository::class.java)
    private val ctxTokenService: ITokenService = mock(ITokenService::class.java)
    private val contextController = UserContextController(
        currentUserHelper = ctxCurrentUserHelper,
        membershipRepository = ctxMembershipRepository,
        tenantRepository = ctxTenantRepository,
        spaceRepository = ctxSpaceRepository,
        identityRepository = ctxIdentityRepository,
        tokenService = ctxTokenService
    )

    @BeforeEach
    fun setUp() {
        net.uiam.core.context.RequestContext.clear()
        `when`(loginAttemptTracker.isLocked(identifier)).thenReturn(false)
    }

    @AfterEach
    fun tearDown() {
        net.uiam.core.context.RequestContext.clear()
    }

    @Test
    fun `password login emits identity_uuid claim matching membership identity uuid`() {
        val mA = MembershipEntity(
            id = 501L, uuid = "m-501", tenantId = 10L, spaceId = 0L,
            username = identifier, status = 1
        )
        `when`(loginMembershipRepository.listMembershipsByUsername(identifier)).thenReturn(listOf(mA))
        `when`(loginMembershipRepository.listMembershipsByEmail(identifier)).thenReturn(emptyList())
        `when`(loginMembershipRepository.listMembershipsByPhone(identifier)).thenReturn(emptyList())
        `when`(loginTenantService.getById(10L)).thenReturn(
            TenantResp(id = "tenant-uuid-10", internalId = 10L, code = "crm-40101", name = "Tenant crm-40101", status = 1)
        )
        `when`(loginCredentialService.verifyPasswordAcrossMemberships(listOf(501L), password))
            .thenReturn(listOf(501L))
        `when`(loginMembershipBaseService.getById(501L)).thenReturn(
            membershipResp(internalId = 501L, identityUuid = identityUuid)
        )
        stubGenerateToken(loginTokenService)

        loginService.login(IdentityLoginReq(identifier = identifier, password = password, tenantCode = null))

        val captor = claimsCaptor()
        verify(loginTokenService).generateToken(
            eq(501L), eq("alice") ?: "", eq("crm-40101") ?: "",
            eq(10L) ?: 0L, eq("Tenant crm-40101") ?: "", eq("crm-40101-login-client") ?: "",
            any(), captor.capture()
        )
        val claims = captor.value
        assertNotNull(claims, "密码登录签发必须携带 extraClaims")
        assertEquals(
            identityUuid, claims["identity_uuid"],
            "identity_uuid claim 必须等于 membership 对应 identity 的 uuid"
        )
    }

    @Test
    fun `mfa verify emits identity_uuid claim matching membership identity uuid`() {
        `when`(controllerMfaPendingTokenService.peekPendingToken("mfa-token")).thenReturn(
            MfaLoginContext(
                userId = 501L, username = "alice",
                tenantCode = "crm-40101", tenantId = 10L, tenantName = "Tenant crm-40101", spaceId = null
            )
        )
        `when`(controllerMfaPendingTokenService.consumePendingToken("mfa-token")).thenReturn(
            MfaLoginContext(
                userId = 501L, username = "alice",
                tenantCode = "crm-40101", tenantId = 10L, tenantName = "Tenant crm-40101", spaceId = null
            )
        )
        `when`(controllerMfaService.verifyMfaCode(501L, "123456"))
            .thenReturn(MfaVerifyResp.success(MfaTypeEnum.TOTP))
        `when`(controllerMembershipBaseService.getById(501L)).thenReturn(
            membershipResp(internalId = 501L, identityUuid = identityUuid)
        )
        stubGenerateToken(controllerTokenService)

        controller.verifyMfa(AuthController.MfaVerifyReq(mfaToken = "mfa-token", code = "123456"))

        val captor = claimsCaptor()
        verify(controllerTokenService).generateToken(
            eq(501L), eq("alice") ?: "", eq("crm-40101") ?: "",
            eq(10L) ?: 0L, eq("Tenant crm-40101") ?: "", eq("crm-40101-login-client") ?: "",
            any(), captor.capture()
        )
        val claims = captor.value
        assertNotNull(claims, "MFA 验证通过后的签发必须携带 extraClaims")
        assertEquals(identityUuid, claims["identity_uuid"])
    }

    @Test
    fun `tenant switch emits identity_uuid claim of target membership identity`() {
        `when`(switchJwtDecoder.decode("current-token")).thenReturn(switchJwt())
        `when`(switchTenantRepository.findTenantByCode("b-corp")).thenReturn(
            net.uiam.core.domain.entity.TenantEntity().apply {
                id = 200L
                code = "b-corp"
                name = "Tenant b-corp"
                status = 1
            }
        )
        `when`(switchMembershipRepository.findMembershipById(11L)).thenReturn(
            MembershipEntity(id = 11L, uuid = "m-11", tenantId = 100L, username = "alice", status = 1, identityId = 500L)
        )
        `when`(switchMembershipRepository.listMembershipsByIdentity(500L)).thenReturn(
            listOf(
                MembershipEntity(id = 11L, uuid = "m-11", tenantId = 100L, username = "alice", status = 1, identityId = 500L),
                MembershipEntity(id = 22L, uuid = "m-22", tenantId = 200L, username = "alice", status = 1, identityId = 500L)
            )
        )
        `when`(switchIdentityInternalService.getEntityById(500L)).thenReturn(
            IdentityEntity(id = 500L, uuid = identityUuid)
        )
        `when`(
            switchAuthorizationService.findByToken(
                any(String::class.java) ?: "",
                any(OAuth2TokenType::class.java) ?: OAuth2TokenType.ACCESS_TOKEN
            )
        ).thenReturn(null)
        stubGenerateToken(switchTokenService)

        switchService.switchTenant("current-token", "b-corp")

        val captor = claimsCaptor()
        verify(switchTokenService).generateToken(
            eq(22L), any(String::class.java) ?: "", eq("b-corp") ?: "",
            eq(200L) ?: 0L, any(String::class.java) ?: "", any(String::class.java) ?: "",
            any(), captor.capture()
        )
        val claims = captor.value
        assertNotNull(claims, "switch-tenant 换发必须携带 extraClaims")
        assertEquals(identityUuid, claims["identity_uuid"])
    }

    @Test
    fun `user context switch emits identity_uuid claim of target membership identity`() {
        `when`(ctxCurrentUserHelper.getCurrentUserContext()).thenReturn(
            UserCurrentContext(membershipId = 11L, identityId = 500L, tenantId = 100L, spaceId = 1L)
        )
        `when`(ctxTenantRepository.findTenantByUuid("tenant-uuid-b")).thenReturn(
            net.uiam.core.domain.entity.TenantEntity().apply {
                id = 200L
                code = "b-corp"
                name = "Tenant b-corp"
                status = 1
            }
        )
        `when`(ctxSpaceRepository.findSpaceByUuid("space-uuid-1")).thenReturn(
            SpaceEntity().apply {
                id = 2L
                uuid = "space-uuid-1"
                code = "hq"
            }
        )
        `when`(ctxMembershipRepository.listMembershipsByIdentity(500L)).thenReturn(
            listOf(
                MembershipEntity(
                    id = 22L, uuid = "m-22", tenantId = 200L, spaceId = 2L,
                    username = "alice", status = 1, identityId = 500L
                )
            )
        )
        `when`(ctxIdentityRepository.findIdentityById(500L)).thenReturn(
            IdentityEntity(id = 500L, uuid = identityUuid)
        )
        stubGenerateToken(ctxTokenService)

        contextController.switchContext(SwitchContextReq(tenantId = "tenant-uuid-b", spaceId = "space-uuid-1"))

        val captor = claimsCaptor()
        verify(ctxTokenService).generateToken(
            eq(22L), eq("alice") ?: "", eq("b-corp") ?: "",
            eq(200L) ?: 0L, eq("Tenant b-corp") ?: "", eq("b-corp-login-client") ?: "",
            any(), captor.capture()
        )
        val claims = captor.value
        assertNotNull(claims, "user context switch 换发必须携带 extraClaims")
        assertEquals(identityUuid, claims["identity_uuid"])
    }

    // ---------- helpers ----------

    @Suppress("UNCHECKED_CAST")
    private fun claimsCaptor(): ArgumentCaptor<Map<String, String>> =
        ArgumentCaptor.forClass(Map::class.java) as ArgumentCaptor<Map<String, String>>

    private fun stubGenerateToken(tokenService: ITokenService) {
        `when`(
            tokenService.generateToken(
                any(Long::class.java) ?: 0L, any(String::class.java) ?: "", any(String::class.java) ?: "",
                any(Long::class.java) ?: 0L, any(String::class.java) ?: "", any(String::class.java) ?: "",
                any(), any()
            )
        ).thenReturn(
            AuthTokenResp(
                accessToken = "access-token", tokenType = "Bearer",
                expiresIn = 3600, refreshToken = "refresh-token"
            )
        )
    }

    private fun membershipResp(internalId: Long, identityUuid: String?) = MembershipResp(
        id = "membership-uuid-$internalId", internalId = internalId,
        tenantId = "tenant-uuid-10", internalTenantId = 10L,
        spaceId = null, internalSpaceId = null,
        username = "alice", memberType = "STANDARD", status = 1,
        isPrimary = false, identityId = identityUuid, internalIdentityId = 500L,
        displayName = null, email = null, phone = null,
        avatarUrl = null, contractStart = null, contractEnd = null,
        createdAt = null, updatedAt = null
    )

    private fun switchJwt(membershipId: Long = 11L): Jwt =
        Jwt.withTokenValue("current-token")
            .header("alg", "RS256")
            .claim("jti", "jti-current")
            .subject("alice")
            .claim("membership_id", membershipId)
            .claim("user_id", membershipId)
            .claim("tenant_id", 100L)
            .claim("client_id", "console-app")
            .expiresAt(Instant.now().plusSeconds(1800))
            .build()
}
