package net.uiam.authn.flow

import jakarta.servlet.http.HttpServletRequest
import java.time.Duration
import java.time.OffsetDateTime
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import org.junit.jupiter.api.assertThrows
import org.mockito.ArgumentMatchers.any
import org.mockito.ArgumentMatchers.anyLong
import org.mockito.ArgumentMatchers.anyString
import org.mockito.ArgumentMatchers.eq
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import org.springframework.context.ApplicationEventPublisher
import org.springframework.data.redis.core.RedisTemplate
import org.springframework.data.redis.core.ValueOperations
import net.uiam.authn.config.LoginSecurityProperties
import net.uiam.authn.domain.resp.AuthTokenResp
import net.uiam.authn.flow.controller.FlowInstanceController
import net.uiam.authn.flow.domain.entity.AuthnFlowEntity
import net.uiam.authn.flow.domain.entity.AuthnFlowPolicyBindingEntity
import net.uiam.authn.flow.domain.entity.AuthnFlowStageBindingEntity
import net.uiam.authn.flow.domain.entity.AuthnPolicyEntity
import net.uiam.authn.flow.domain.entity.AuthnStageEntity
import net.uiam.authn.flow.domain.enums.StageTypeEnum
import net.uiam.authn.flow.domain.req.FlowInstanceCreateReq
import net.uiam.authn.flow.domain.req.StageExecuteReq
import net.uiam.authn.flow.engine.FlowBindingLoader
import net.uiam.authn.flow.engine.FlowEngine
import net.uiam.authn.flow.engine.FlowResolver
import net.uiam.authn.flow.engine.SpaceScopedLoginOptionsPort
import net.uiam.authn.flow.policy.FlowPolicyEvaluator
import net.uiam.authn.flow.repository.AuthnAppFlowBindingRepository
import net.uiam.authn.flow.repository.AuthnFlowPolicyBindingRepository
import net.uiam.authn.flow.repository.AuthnFlowRepository
import net.uiam.authn.flow.repository.AuthnFlowStageBindingRepository
import net.uiam.authn.flow.repository.AuthnPolicyRepository
import net.uiam.authn.flow.repository.AuthnStageRepository
import net.uiam.authn.flow.stage.IdentificationStageExecutor
import net.uiam.authn.flow.stage.MethodChooserStageExecutor
import net.uiam.authn.flow.stage.MfaValidateStageExecutor
import net.uiam.authn.flow.stage.TenantSelectionStageExecutor
import net.uiam.authn.flow.store.FlowEngineProperties
import net.uiam.authn.flow.store.InMemoryFlowSessionStore
import net.uiam.authn.repository.ApplicationRepository
import net.uiam.authn.service.ICredentialBaseService
import net.uiam.authn.service.ILoginAttemptService
import net.uiam.authn.service.IMfaService
import net.uiam.authn.service.ITokenService
import net.uiam.authn.service.OidcClientApplicationRow
import net.uiam.authn.service.OidcClientDirectory
import net.uiam.authn.service.impl.CrossTenantCredentialDiscovery
import net.uiam.authn.support.FlowCreationRateLimiter
import net.uiam.authn.tracker.RedisLoginAttemptTracker
import net.uiam.connector.core.api.ConnectorConfig
import net.uiam.connector.core.api.ConnectorProvider
import net.uiam.connector.core.api.LoginMode
import net.uiam.connector.core.domain.entity.ConnectorConfigEntity
import net.uiam.connector.core.service.ConnectorConfigService
import net.uiam.connector.core.service.SocialIdentityService
import net.uiam.connector.core.service.SocialLoginService
import net.uiam.connector.core.service.SocialTokenService
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.entity.SpaceEntity
import net.uiam.core.domain.entity.SystemConfigEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.enums.Feature
import net.uiam.core.domain.resp.MembershipResp
import net.uiam.core.domain.resp.TenantResp
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.repository.SpaceRepository
import net.uiam.core.repository.SystemConfigRepository
import net.uiam.core.service.ISystemConfigService
import net.uiam.core.service.identity.IMembershipBaseService
import net.uiam.core.service.impl.SystemConfigServiceImpl
import net.uiam.core.service.space.ISpaceFeatureService
import net.uiam.core.service.system.ITenantBaseService
import tech.zhenbei.unilibs.rest.problem.ProblemException
import tools.jackson.databind.json.JsonMapper

class FlowEngineContextAndLockTest {

    private val flowId = 9001770000000000001L
    private val flowSlug = "default-authentication"
    private val stageIdentId = 9001770000000000011L
    private val stageTenantId = 9001770000000000013L
    private val stageMfaId = 9001770000000000012L
    private val policyMfaId = 9001770000000000021L
    private val policyCandidatesId = 9001770000000000022L
    private val bIdentId = 9001770000000000031L
    private val bMfaId = 9001770000000000032L
    private val bTenantId = 9001770000000000033L
    private val bIdentUuid = "0198aaaa-7f01-7def-9001-000000000031"
    private val bMfaUuid = "0198aaaa-7f01-7def-9001-000000000032"
    private val bTenantUuid = "0198aaaa-7f01-7def-9001-000000000033"

    private val redisValues = linkedMapOf<String, Any>()
    private val mapper = JsonMapper.builder().findAndAddModules().build()

    private lateinit var store: InMemoryFlowSessionStore
    private lateinit var oidcClientDirectory: OidcClientDirectory
    private lateinit var tenantService: ITenantBaseService
    private lateinit var spaceRepository: SpaceRepository
    private lateinit var systemConfigService: ISystemConfigService
    private lateinit var spaceFeatureService: ISpaceFeatureService
    private lateinit var connectorConfigService: ConnectorConfigService
    private lateinit var membershipRepository: MembershipRepository
    private lateinit var credentialService: ICredentialBaseService
    private lateinit var membershipBaseService: IMembershipBaseService
    private lateinit var tokenService: ITokenService
    private lateinit var mfaService: IMfaService
    private lateinit var engine: FlowEngine
    private lateinit var controller: FlowInstanceController

    private class FakeConnectorConfig : ConnectorConfig()

    @BeforeTest
    fun setUp() {
        RequestContext.clear()
        redisValues.clear()
        store = InMemoryFlowSessionStore()

        val flowRepo = mock(AuthnFlowRepository::class.java)
        `when`(flowRepo.findSystemBySlug(flowSlug)).thenReturn(
            AuthnFlowEntity(
                id = flowId,
                uuid = "0198aaaa-7f01-7def-9001-000000000001",
                tenantId = 0,
                slug = flowSlug,
                name = "默认登录流程",
                designation = "AUTHENTICATION",
                enabled = true,
                system = true,
            )
        )

        val stageBindingRepo = mock(AuthnFlowStageBindingRepository::class.java)
        `when`(stageBindingRepo.listByFlowOrdered(flowId)).thenReturn(
            listOf(
                AuthnFlowStageBindingEntity(id = bIdentId, uuid = bIdentUuid, tenantId = 0, flowId = flowId, stageId = stageIdentId, orderNum = 10),
                AuthnFlowStageBindingEntity(id = bTenantId, uuid = bTenantUuid, tenantId = 0, flowId = flowId, stageId = stageTenantId, orderNum = 20),
                AuthnFlowStageBindingEntity(id = bMfaId, uuid = bMfaUuid, tenantId = 0, flowId = flowId, stageId = stageMfaId, orderNum = 30),
            )
        )

        val stageRepo = mock(AuthnStageRepository::class.java)
        `when`(stageRepo.findById(stageIdentId)).thenReturn(
            AuthnStageEntity(id = stageIdentId, uuid = "stage-ident", tenantId = 0, name = "账密识别", stageType = StageTypeEnum.IDENTIFICATION.name, enabled = true)
        )
        `when`(stageRepo.findById(stageTenantId)).thenReturn(
            AuthnStageEntity(id = stageTenantId, uuid = "stage-tenant", tenantId = 0, name = "租户选择", stageType = StageTypeEnum.TENANT_SELECTION.name, enabled = true)
        )
        `when`(stageRepo.findById(stageMfaId)).thenReturn(
            AuthnStageEntity(id = stageMfaId, uuid = "stage-mfa", tenantId = 0, name = "MFA 验证", stageType = StageTypeEnum.MFA_VALIDATE.name, enabled = true)
        )

        val policyBindingRepo = mock(AuthnFlowPolicyBindingRepository::class.java)
        `when`(policyBindingRepo.listByFlow(flowId)).thenReturn(emptyList())
        `when`(policyBindingRepo.listByStageBinding(bIdentId)).thenReturn(emptyList())
        `when`(policyBindingRepo.listByStageBinding(bTenantId)).thenReturn(
            listOf(AuthnFlowPolicyBindingEntity(id = 42L, uuid = "fpb-42", tenantId = 0, flowId = null, stageBindingId = bTenantId, policyId = policyCandidatesId))
        )
        `when`(policyBindingRepo.listByStageBinding(bMfaId)).thenReturn(
            listOf(AuthnFlowPolicyBindingEntity(id = 41L, uuid = "fpb-41", tenantId = 0, flowId = null, stageBindingId = bMfaId, policyId = policyMfaId))
        )

        val policyRepo = mock(AuthnPolicyRepository::class.java)
        `when`(policyRepo.findById(policyMfaId)).thenReturn(
            AuthnPolicyEntity(id = policyMfaId, uuid = "policy-mfa", tenantId = 0, name = "内置-要求MFA", mode = "REQUIRE", condition = "user.mfaEnabled", enabled = true)
        )
        `when`(policyRepo.findById(policyCandidatesId)).thenReturn(
            AuthnPolicyEntity(id = policyCandidatesId, uuid = "policy-candidates", tenantId = 0, name = "内置-多租户候选", mode = "REQUIRE", condition = "flow.tenantCandidates > 1", enabled = true)
        )

        oidcClientDirectory = mock(OidcClientDirectory::class.java)
        tenantService = mock(ITenantBaseService::class.java)
        spaceRepository = mock(SpaceRepository::class.java)
        systemConfigService = mock(ISystemConfigService::class.java)
        spaceFeatureService = mock(ISpaceFeatureService::class.java)
        connectorConfigService = mock(ConnectorConfigService::class.java)
        membershipRepository = mock(MembershipRepository::class.java)
        credentialService = mock(ICredentialBaseService::class.java)
        membershipBaseService = mock(IMembershipBaseService::class.java)
        tokenService = mock(ITokenService::class.java)
        mfaService = mock(IMfaService::class.java)

        `when`(
            tokenService.generateToken(anyLong(), anyString(), anyString(), anyLong(), anyString(), anyString(), any(), any())
        ).thenReturn(AuthTokenResp(accessToken = "at-1", refreshToken = "rt-1", tokenType = "Bearer", expiresIn = 3600L))

        val redisTemplate = mock(RedisTemplate::class.java) as RedisTemplate<String, Any>
        @Suppress("UNCHECKED_CAST")
        val valueOps = mock(ValueOperations::class.java) as ValueOperations<String, Any>
        `when`(redisTemplate.opsForValue()).thenReturn(valueOps)
        `when`(valueOps.set(anyString(), any(), any(Duration::class.java))).thenAnswer { inv ->
            val key = inv.getArgument<String>(0)
            val value = inv.getArgument<Any>(1)
            redisValues[key] = value
            Unit
        }
        `when`(valueOps.get(anyString())).thenAnswer { inv -> redisValues[inv.getArgument<String>(0)] }

        val socialLoginService = SocialLoginService().apply {
            this.configService = connectorConfigService
            this.identityService = mock(SocialIdentityService::class.java)
            this.redisTemplate = redisTemplate
            this.tokenIssuer = mock(SocialTokenService::class.java)
            this.eventPublisher = mock(ApplicationEventPublisher::class.java)
            this.spaceRepository = this@FlowEngineContextAndLockTest.spaceRepository
        }

        val loginAttemptTracker = mock(RedisLoginAttemptTracker::class.java)
        val discovery = CrossTenantCredentialDiscovery(membershipRepository, tenantService, credentialService, loginAttemptTracker)

        val identExecutor = IdentificationStageExecutor(discovery, tenantService)
        val methodChooserExecutor = MethodChooserStageExecutor(socialLoginService, "http://localhost:8081")
        val mfaExecutor = MfaValidateStageExecutor(mfaService)
        val tenantSelectionExecutor = TenantSelectionStageExecutor()

        val loginOptionsPort = SpaceScopedLoginOptionsPort(spaceRepository, connectorConfigService)
        val resolver = FlowResolver(flowRepo, mock(AuthnAppFlowBindingRepository::class.java)) { null }

        engine = FlowEngine(
            store = store,
            bindingLoader = FlowBindingLoader(stageBindingRepo, stageRepo, policyBindingRepo, policyRepo),
            resolver = resolver,
            executors = mapOf(
                StageTypeEnum.IDENTIFICATION to identExecutor,
                StageTypeEnum.MFA_VALIDATE to mfaExecutor,
                StageTypeEnum.TENANT_SELECTION to tenantSelectionExecutor,
                StageTypeEnum.METHOD_CHOOSER to methodChooserExecutor,
            ),
            policyEvaluator = FlowPolicyEvaluator(),
            membershipBaseService = membershipBaseService,
            tenantService = tenantService,
            mfaService = mfaService,
            tokenService = tokenService,
            eventPublisher = mock(ApplicationEventPublisher::class.java),
            props = FlowEngineProperties(),
            loginAttemptTracker = loginAttemptTracker,
            loginAttemptService = mock(ILoginAttemptService::class.java),
            loginSecurityProperties = LoginSecurityProperties(),
            loginOptionsPort = loginOptionsPort,
            oidcClientDirectory = oidcClientDirectory,
            spaceRepository = spaceRepository,
            systemConfigService = systemConfigService,
            spaceFeatureService = spaceFeatureService,
        )
        controller = FlowInstanceController(engine, mock(FlowCreationRateLimiter::class.java))
    }

    @AfterTest
    fun tearDown() {
        RequestContext.clear()
    }

    @Test
    fun `system-login-client populates spaceId showTenantCode unlocked and selfSignupEnabled`() {
        val sysClient = OidcClientApplicationRow(
            uuid = "app-sys-uuid",
            name = "System Login Client",
            clientId = "system-login-client",
            tenantId = 1L,
            defaultSpaceCode = "default",
            isCrossTenant = true,
            type = "SPA",
        )
        val sysSpace = SpaceEntity(
            id = 10L,
            uuid = "space-sys-uuid",
            tenantId = 1L,
            code = "default",
            status = 1,
            passkeyEnabled = true,
        )
        `when`(oidcClientDirectory.findByClientId("system-login-client")).thenReturn(sysClient)
        `when`(spaceRepository.findSpaceByCode(1L, "default")).thenReturn(sysSpace)
        `when`(spaceRepository.findSpaceById(10L)).thenReturn(sysSpace)
        `when`(connectorConfigService.listEnabled(10L, null)).thenReturn(
            listOf(ConnectorConfigEntity(connectorType = "github"))
        )
        `when`(systemConfigService.getBoolean("login.allow_self_signup", false)).thenReturn(true)
        `when`(spaceFeatureService.isFeatureEnabled(10L, Feature.SELF_REGISTRATION)).thenReturn(true)

        val resp = controller.start(FlowInstanceCreateReq(clientId = "system-login-client"), mock(HttpServletRequest::class.java))

        assertEquals("PENDING", resp.state)
        val payload = resp.currentStage?.payload
        assertNotNull(payload)
        assertEquals("space-sys-uuid", payload.spaceId)
        assertTrue(payload.showTenantCode)
        assertFalse(payload.tenantLocked)
        assertTrue(payload.selfSignupEnabled)
        assertTrue(payload.methodOptions.any { it.type == "PASSKEY" })
        assertTrue(payload.methodOptions.any { it.type == "SOCIAL" && it.connectorType == "github" })

        // Space feature off -> selfSignupEnabled = false even when global config is true
        `when`(spaceFeatureService.isFeatureEnabled(10L, Feature.SELF_REGISTRATION)).thenReturn(false)
        val respNoSignup = controller.start(FlowInstanceCreateReq(clientId = "system-login-client"), mock(HttpServletRequest::class.java))
        assertFalse(respNoSignup.currentStage!!.payload.selfSignupEnabled)
    }

    @Test
    fun `single-tenant client locks tenant hides tenant code and rejects cross-tenant credentials`() {
        val acmeTenant = TenantResp(id = "t-acme", internalId = 10L, code = "acme", name = "Acme", status = 1)
        val globexTenant = TenantResp(id = "t-globex", internalId = 20L, code = "globex", name = "Globex", status = 1)
        val acmeClient = OidcClientApplicationRow(
            uuid = "app-acme-uuid",
            name = "Acme Portal",
            clientId = "acme-web",
            tenantId = 10L,
            defaultSpaceCode = null,
            isCrossTenant = false,
            type = "SPA",
        )
        val acmePortalSpace = SpaceEntity(
            id = 101L,
            uuid = "space-acme-portal",
            tenantId = 10L,
            code = "portal",
            status = 1,
            passkeyEnabled = false,
        )
        `when`(oidcClientDirectory.findByClientId("acme-web")).thenReturn(acmeClient)
        `when`(tenantService.getById(10L)).thenReturn(acmeTenant)
        `when`(tenantService.getById(20L)).thenReturn(globexTenant)
        `when`(spaceRepository.findSpaceByCode(10L, "default")).thenReturn(null)
        `when`(spaceRepository.findSpaceByCode(10L, "portal")).thenReturn(acmePortalSpace)
        `when`(spaceRepository.findSpaceById(101L)).thenReturn(acmePortalSpace)
        `when`(connectorConfigService.listEnabled(101L, null)).thenReturn(emptyList())

        val started = controller.start(FlowInstanceCreateReq(clientId = "acme-web"), mock(HttpServletRequest::class.java))
        val payload = started.currentStage!!.payload
        assertEquals("space-acme-portal", payload.spaceId)
        assertTrue(payload.tenantLocked)
        assertFalse(payload.showTenantCode)

        // Bob only belongs to tenant 20L (globex) -> rejected under acme-web lock
        val bobGlobex = MembershipEntity(id = 202L, tenantId = 20L, identityId = 9002L, username = "bob", status = 1)
        `when`(membershipRepository.listMembershipsByUsername("bob")).thenReturn(listOf(bobGlobex))
        `when`(membershipRepository.listMembershipsByEmail("bob")).thenReturn(emptyList())
        `when`(membershipRepository.listMembershipsByPhone("bob")).thenReturn(emptyList())
        `when`(credentialService.verifyPasswordAcrossMemberships(listOf(202L), "pw")).thenReturn(listOf(202L))

        val ex = assertThrows<ProblemException> {
            controller.executeStage(
                started.flowToken,
                started.currentStage!!.bindingUuid,
                StageExecuteReq(identifier = "bob", password = "pw"),
            )
        }
        assertEquals(ErrorCodeEnum.INVALID_CREDENTIALS.problemCode, ex.code)

        // Alice belongs to BOTH 10L and 20L -> locked flow picks 10L directly without TENANT_SELECTION
        val aliceAcme = MembershipEntity(id = 1010L, tenantId = 10L, identityId = 9001L, username = "alice", status = 1)
        val aliceGlobex = MembershipEntity(id = 2020L, tenantId = 20L, identityId = 9001L, username = "alice", status = 1)
        `when`(membershipRepository.listMembershipsByUsername("alice")).thenReturn(listOf(aliceAcme, aliceGlobex))
        `when`(membershipRepository.listMembershipsByEmail("alice")).thenReturn(emptyList())
        `when`(membershipRepository.listMembershipsByPhone("alice")).thenReturn(emptyList())
        `when`(credentialService.verifyPasswordAcrossMemberships(listOf(1010L), "pw")).thenReturn(listOf(1010L))
        `when`(membershipBaseService.getById(1010L)).thenReturn(
            MembershipResp(
                id = "m-alice-acme",
                internalId = 1010L,
                tenantId = "t-acme",
                internalTenantId = 10L,
                spaceId = "space-acme-portal",
                username = "alice",
                memberType = "STANDARD",
                status = 1,
                isPrimary = true,
                identityId = "id-alice",
                createdAt = OffsetDateTime.now(),
                updatedAt = OffsetDateTime.now(),
            )
        )
        `when`(mfaService.isMfaEnabled(1010L)).thenReturn(false)

        val completed = controller.executeStage(
            started.flowToken,
            started.currentStage!!.bindingUuid,
            StageExecuteReq(identifier = "alice", password = "pw"),
        )
        assertEquals("COMPLETED", completed.state)
        assertEquals("acme", completed.tenant?.code)
    }

    @Test
    fun `explicit tenant_code locks tenant hides tenant code and rejects cross-tenant credentials`() {
        val acmeTenant = TenantResp(id = "t-acme", internalId = 10L, code = "acme", name = "Acme", status = 1)
        val firstActiveSpace = SpaceEntity(id = 109L, uuid = "space-staff", tenantId = 10L, code = "staff", status = 1)
        `when`(tenantService.getByCode("acme")).thenReturn(acmeTenant)
        `when`(tenantService.getById(10L)).thenReturn(acmeTenant)
        `when`(spaceRepository.findSpaceByCode(10L, "default")).thenReturn(null)
        `when`(spaceRepository.findSpaceByCode(10L, "portal")).thenReturn(null)
        `when`(spaceRepository.listSpacesByStatus(10L, "ACTIVE")).thenReturn(listOf(firstActiveSpace))
        `when`(spaceRepository.findSpaceById(109L)).thenReturn(firstActiveSpace)
        `when`(connectorConfigService.listEnabled(109L, null)).thenReturn(emptyList())

        val started = controller.start(FlowInstanceCreateReq(tenantCode = "acme"), mock(HttpServletRequest::class.java))
        assertEquals("space-staff", started.currentStage!!.payload.spaceId)
        assertTrue(started.currentStage!!.payload.tenantLocked)
        assertFalse(started.currentStage!!.payload.showTenantCode)

        val bobGlobex = MembershipEntity(id = 202L, tenantId = 20L, identityId = 9002L, username = "bob", status = 1)
        `when`(membershipRepository.listMembershipsByUsername("bob")).thenReturn(listOf(bobGlobex))
        `when`(membershipRepository.listMembershipsByEmail("bob")).thenReturn(emptyList())
        `when`(membershipRepository.listMembershipsByPhone("bob")).thenReturn(emptyList())

        val ex = assertThrows<ProblemException> {
            controller.executeStage(
                started.flowToken,
                started.currentStage!!.bindingUuid,
                StageExecuteReq(identifier = "bob", password = "pw"),
            )
        }
        assertEquals(ErrorCodeEnum.INVALID_CREDENTIALS.problemCode, ex.code)
    }

    @Test
    fun `spaceless flow without client_id or tenant_code returns null spaceId and passkey disabled`() {
        `when`(systemConfigService.getBoolean("login.allow_self_signup", false)).thenReturn(true)

        val started = controller.start(FlowInstanceCreateReq(), mock(HttpServletRequest::class.java))
        val payload = started.currentStage!!.payload

        assertNull(payload.spaceId)
        assertTrue(payload.showTenantCode)
        assertFalse(payload.tenantLocked)
        assertFalse(payload.selfSignupEnabled)
        assertEquals(listOf("PASSWORD", "QR"), payload.methodOptions.map { it.type })
        assertFalse(payload.methodOptions.any { it.type == "PASSKEY" })
    }

    @Test
    fun `executeStage on IDENTIFICATION with method social github launches static redirect_uri and saves S1 Redis state`() {
        val sysClient = OidcClientApplicationRow(
            uuid = "app-sys-uuid",
            name = "System Login Client",
            clientId = "system-login-client",
            tenantId = 1L,
            defaultSpaceCode = "default",
            isCrossTenant = true,
            type = "SPA",
        )
        val sysSpace = SpaceEntity(id = 10L, uuid = "space-sys-uuid", tenantId = 1L, code = "default", status = 1)
        val provider = mock(ConnectorProvider::class.java)
        val entity = ConnectorConfigEntity(id = 55L, spaceId = 10L, connectorType = "github", enabled = true)
        val config = FakeConnectorConfig()

        `when`(oidcClientDirectory.findByClientId("system-login-client")).thenReturn(sysClient)
        `when`(spaceRepository.findSpaceByCode(1L, "default")).thenReturn(sysSpace)
        `when`(spaceRepository.findSpaceById(10L)).thenReturn(sysSpace)
        `when`(connectorConfigService.listEnabled(10L, null)).thenReturn(listOf(entity))
        `when`(connectorConfigService.getEnabledConfigOrThrow(10L, "github")).thenReturn(entity to provider)
        `when`(connectorConfigService.parseConfig(entity, provider)).thenReturn(config)
        `when`(provider.getLoginMode()).thenReturn(LoginMode.REDIRECT)
        `when`(provider.getEmbeddedSdkUrl()).thenReturn(null)
        `when`(provider.getEmbeddedLoginParams(config)).thenReturn(emptyMap())
        `when`(provider.getAuthorizationUrl(eq(config) ?: config, anyString(), anyString())).thenAnswer { inv ->
            val redirectUri = inv.getArgument<String>(1)
            val state = inv.getArgument<String>(2)
            "https://github.com/login/oauth/authorize?redirect_uri=${java.net.URLEncoder.encode(redirectUri, Charsets.UTF_8)}&state=$state"
        }

        val started = controller.start(FlowInstanceCreateReq(clientId = "system-login-client"), mock(HttpServletRequest::class.java))
        val launched = controller.executeStage(
            started.flowToken,
            started.currentStage!!.bindingUuid,
            StageExecuteReq(method = "social:github"),
        )

        assertEquals("PENDING", launched.state)
        assertEquals(StageTypeEnum.IDENTIFICATION.name, launched.currentStage?.stageType)
        val launch = launched.currentStage?.payload?.launch
        assertNotNull(launch)
        assertEquals("redirect", launch.mode)
        assertNotNull(launch.state)
        val expectedStaticRedirectUri = "http://localhost:8081/v1/connectors/github/redirect-callback"
        assertTrue(launch.authUrl!!.contains(java.net.URLEncoder.encode(expectedStaticRedirectUri, Charsets.UTF_8)))
        assertFalse(launch.authUrl!!.contains("space_id="))
        assertFalse(launch.authUrl!!.contains("flow_token="))

        val storedJson = redisValues["oauth:state:${launch.state}"] as? String
        assertNotNull(storedJson)
        val tree = mapper.readTree(storedJson)
        assertEquals("github", tree.get("connectorType").asString())
        assertEquals(10L, tree.get("spaceId").asLong())
        assertEquals(expectedStaticRedirectUri, tree.get("redirectUri").asString())
        assertEquals(started.flowToken, tree.get("flowToken").asString())
    }

    @Test
    fun `app_uuid resolves client defaultSpaceCode and blocks conflicting tenant_code`() {
        val acmeTenant = TenantResp(id = "t-acme", internalId = 10L, code = "acme", name = "Acme", status = 1)
        val globexTenant = TenantResp(id = "t-globex", internalId = 20L, code = "globex", name = "Globex", status = 1)
        val customClient = OidcClientApplicationRow(
            uuid = "app-custom-uuid",
            name = "Custom App",
            clientId = "custom-app",
            tenantId = 10L,
            defaultSpaceCode = "workspace-a",
            isCrossTenant = false,
            type = "SPA",
        )
        val workspaceA = SpaceEntity(id = 105L, uuid = "space-workspace-a", tenantId = 10L, code = "workspace-a", status = 1)
        `when`(oidcClientDirectory.findByUuid("app-custom-uuid")).thenReturn(customClient)
        `when`(tenantService.getById(10L)).thenReturn(acmeTenant)
        `when`(tenantService.getByCode("globex")).thenReturn(globexTenant)
        `when`(spaceRepository.findSpaceByCode(10L, "workspace-a")).thenReturn(workspaceA)
        `when`(spaceRepository.findSpaceById(105L)).thenReturn(workspaceA)
        `when`(connectorConfigService.listEnabled(105L, null)).thenReturn(emptyList())

        val started = controller.start(FlowInstanceCreateReq(appUuid = "app-custom-uuid"), mock(HttpServletRequest::class.java))
        assertEquals("space-workspace-a", started.currentStage!!.payload.spaceId)
        assertTrue(started.currentStage!!.payload.tenantLocked)

        val conflict = assertThrows<ProblemException> {
            controller.start(
                FlowInstanceCreateReq(appUuid = "app-custom-uuid", tenantCode = "globex"),
                mock(HttpServletRequest::class.java),
            )
        }
        assertEquals(ErrorCodeEnum.ACCESS_DENIED.problemCode, conflict.code)
    }

    @Test
    fun `unknown or disabled tenant_code on start throws expected error`() {
        `when`(tenantService.getByCode("missing")).thenReturn(null)
        val missingEx = assertThrows<ProblemException> {
            controller.start(FlowInstanceCreateReq(tenantCode = "missing"), mock(HttpServletRequest::class.java))
        }
        assertEquals(ErrorCodeEnum.TENANT_NOT_FOUND.problemCode, missingEx.code)

        `when`(tenantService.getByCode("disabled")).thenReturn(
            TenantResp(id = "t-dis", internalId = 30L, code = "disabled", name = "Disabled", status = 0)
        )
        val disabledEx = assertThrows<ProblemException> {
            controller.start(FlowInstanceCreateReq(tenantCode = "disabled"), mock(HttpServletRequest::class.java))
        }
        assertEquals(ErrorCodeEnum.TENANT_DISABLED.problemCode, disabledEx.code)
    }

    @Test
    fun `executeStage on IDENTIFICATION supports qr direct launch and tenantCode filter on unlocked client`() {
        val sysClient = OidcClientApplicationRow(
            uuid = "app-sys-uuid",
            name = "System Login Client",
            clientId = "system-login-client",
            tenantId = 1L,
            defaultSpaceCode = "default",
            isCrossTenant = true,
            type = "SPA",
        )
        val sysSpace = SpaceEntity(id = 10L, uuid = "space-sys-uuid", tenantId = 1L, code = "default", status = 1)
        val acmeTenant = TenantResp(id = "t-acme", internalId = 10L, code = "acme", name = "Acme", status = 1)
        `when`(oidcClientDirectory.findByClientId("system-login-client")).thenReturn(sysClient)
        `when`(spaceRepository.findSpaceByCode(1L, "default")).thenReturn(sysSpace)
        `when`(spaceRepository.findSpaceById(10L)).thenReturn(sysSpace)
        `when`(connectorConfigService.listEnabled(10L, null)).thenReturn(emptyList())
        `when`(tenantService.getByCode("acme")).thenReturn(acmeTenant)
        `when`(tenantService.getById(10L)).thenReturn(acmeTenant)

        val started = controller.start(FlowInstanceCreateReq(clientId = "system-login-client"), mock(HttpServletRequest::class.java))
        val qrResp = controller.executeStage(
            started.flowToken,
            started.currentStage!!.bindingUuid,
            StageExecuteReq(method = "qr"),
        )
        assertEquals("PENDING", qrResp.state)
        assertEquals("direct", qrResp.currentStage?.payload?.launch?.mode)

        // Submit credentials with tenantCode="acme" while unlocked -> filters discovery to tenant 10L
        val aliceAcme = MembershipEntity(id = 1010L, tenantId = 10L, identityId = 9001L, username = "alice", status = 1)
        val aliceGlobex = MembershipEntity(id = 2020L, tenantId = 20L, identityId = 9001L, username = "alice", status = 1)
        `when`(membershipRepository.listMembershipsByUsername("alice")).thenReturn(listOf(aliceAcme, aliceGlobex))
        `when`(membershipRepository.listMembershipsByEmail("alice")).thenReturn(emptyList())
        `when`(membershipRepository.listMembershipsByPhone("alice")).thenReturn(emptyList())
        `when`(credentialService.verifyPasswordAcrossMemberships(listOf(1010L), "pw")).thenReturn(listOf(1010L))
        `when`(membershipBaseService.getById(1010L)).thenReturn(
            MembershipResp(
                id = "m-alice-acme",
                internalId = 1010L,
                tenantId = "t-acme",
                internalTenantId = 10L,
                spaceId = "space-sys-uuid",
                username = "alice",
                memberType = "STANDARD",
                status = 1,
                isPrimary = true,
                identityId = "id-alice",
                createdAt = OffsetDateTime.now(),
                updatedAt = OffsetDateTime.now(),
            )
        )
        `when`(mfaService.isMfaEnabled(1010L)).thenReturn(false)

        val completed = controller.executeStage(
            started.flowToken,
            started.currentStage!!.bindingUuid,
            StageExecuteReq(identifier = "alice", password = "pw", tenantCode = "acme", method = "password"),
        )
        assertEquals("COMPLETED", completed.state)
        assertEquals("acme", completed.tenant?.code)
    }

    @Test
    fun `cross-tenant client with explicit tenant_code resolves explicit tenant space not client space`() {
        val sysClient = OidcClientApplicationRow(
            uuid = "app-sys-uuid",
            name = "System Login Client",
            clientId = "system-login-client",
            tenantId = 1L,
            defaultSpaceCode = "default",
            isCrossTenant = true,
            type = "SPA",
        )
        val sysSpace = SpaceEntity(id = 10L, uuid = "space-sys-uuid", tenantId = 1L, code = "default", status = 1)
        val acmeTenant = TenantResp(id = "t-acme", internalId = 10L, code = "acme", name = "Acme", status = 1)
        val acmePortalSpace = SpaceEntity(id = 201L, uuid = "space-acme-portal", tenantId = 10L, code = "portal", status = 1)

        `when`(oidcClientDirectory.findByClientId("system-login-client")).thenReturn(sysClient)
        `when`(spaceRepository.findSpaceByCode(1L, "default")).thenReturn(sysSpace)
        `when`(tenantService.getByCode("acme")).thenReturn(acmeTenant)
        `when`(spaceRepository.findSpaceByCode(10L, "default")).thenReturn(null)
        `when`(spaceRepository.findSpaceByCode(10L, "portal")).thenReturn(acmePortalSpace)
        `when`(spaceRepository.findSpaceById(201L)).thenReturn(acmePortalSpace)
        `when`(connectorConfigService.listEnabled(201L, null)).thenReturn(emptyList())

        val started = controller.start(
            FlowInstanceCreateReq(clientId = "system-login-client", tenantCode = "acme"),
            mock(HttpServletRequest::class.java),
        )

        val payload = started.currentStage!!.payload
        assertEquals("space-acme-portal", payload.spaceId)
        assertTrue(payload.tenantLocked)
        assertFalse(payload.showTenantCode)
    }

    @Test
    fun `recordPrimaryFactor rejects mismatched tenant membership when flow tenant is locked`() {
        val acmeTenant = TenantResp(id = "t-acme", internalId = 10L, code = "acme", name = "Acme", status = 1)
        val acmeClient = OidcClientApplicationRow(
            uuid = "app-acme-uuid",
            name = "Acme Portal",
            clientId = "acme-web",
            tenantId = 10L,
            defaultSpaceCode = "default",
            isCrossTenant = false,
            type = "SPA",
        )
        val acmeSpace = SpaceEntity(id = 101L, uuid = "space-acme-default", tenantId = 10L, code = "default", status = 1)
        `when`(oidcClientDirectory.findByClientId("acme-web")).thenReturn(acmeClient)
        `when`(tenantService.getById(10L)).thenReturn(acmeTenant)
        `when`(spaceRepository.findSpaceByCode(10L, "default")).thenReturn(acmeSpace)
        `when`(spaceRepository.findSpaceById(101L)).thenReturn(acmeSpace)
        `when`(connectorConfigService.listEnabled(101L, null)).thenReturn(emptyList())

        `when`(membershipBaseService.getById(202L)).thenReturn(
            MembershipResp(
                id = "m-bob-globex",
                internalId = 202L,
                tenantId = "t-globex",
                internalTenantId = 20L,
                spaceId = "space-globex",
                username = "bob",
                memberType = "STANDARD",
                status = 1,
                isPrimary = true,
                identityId = "id-bob",
                createdAt = OffsetDateTime.now(),
                updatedAt = OffsetDateTime.now(),
            )
        )
        `when`(membershipBaseService.getById(1010L)).thenReturn(
            MembershipResp(
                id = "m-alice-acme",
                internalId = 1010L,
                tenantId = "t-acme",
                internalTenantId = 10L,
                spaceId = "space-acme-default",
                username = "alice",
                memberType = "STANDARD",
                status = 1,
                isPrimary = true,
                identityId = "id-alice",
                createdAt = OffsetDateTime.now(),
                updatedAt = OffsetDateTime.now(),
            )
        )
        `when`(mfaService.isMfaEnabled(1010L)).thenReturn(false)

        val started = controller.start(FlowInstanceCreateReq(clientId = "acme-web"), mock(HttpServletRequest::class.java))
        val denied = assertThrows<ProblemException> {
            engine.recordPrimaryFactor(started.flowToken, 202L, 202L)
        }
        assertEquals(ErrorCodeEnum.ACCESS_DENIED.problemCode, denied.code)

        // Failed backfill did not write PRIMARY_FACTOR_PASSED; valid locked-tenant membership still completes
        val completed = engine.recordPrimaryFactor(started.flowToken, 1010L, 1010L)
        assertEquals("COMPLETED", completed.state)
        assertEquals("acme", completed.tenant?.code)
    }

    @Test
    fun `computeSelfSignupEnabled reads global 0-0 config under runAsSystem despite RequestContext tenant pollution`() {
        val sysConfigRepo = mock(SystemConfigRepository::class.java)
        `when`(sysConfigRepo.findByKey(0L, 0L, "login.allow_self_signup")).thenReturn(
            SystemConfigEntity(tenantId = 0L, spaceId = 0L, configKey = "login.allow_self_signup", configValue = "true")
        )
        `when`(sysConfigRepo.findByKey(10L, 101L, "login.allow_self_signup")).thenReturn(
            SystemConfigEntity(tenantId = 10L, spaceId = 101L, configKey = "login.allow_self_signup", configValue = "false")
        )
        val realSystemConfigService = SystemConfigServiceImpl(sysConfigRepo)

        val flowRepo = mock(AuthnFlowRepository::class.java)
        `when`(flowRepo.findSystemBySlug(flowSlug)).thenReturn(
            AuthnFlowEntity(
                id = flowId,
                uuid = "0198aaaa-7f01-7def-9001-000000000001",
                tenantId = 0,
                slug = flowSlug,
                name = "默认登录流程",
                designation = "AUTHENTICATION",
                enabled = true,
                system = true,
            )
        )
        val stageBindingRepo = mock(AuthnFlowStageBindingRepository::class.java)
        `when`(stageBindingRepo.listByFlowOrdered(flowId)).thenReturn(
            listOf(AuthnFlowStageBindingEntity(id = bIdentId, uuid = bIdentUuid, tenantId = 0, flowId = flowId, stageId = stageIdentId, orderNum = 10))
        )
        val stageRepo = mock(AuthnStageRepository::class.java)
        `when`(stageRepo.findById(stageIdentId)).thenReturn(
            AuthnStageEntity(id = stageIdentId, uuid = "stage-ident", tenantId = 0, name = "账密识别", stageType = StageTypeEnum.IDENTIFICATION.name, enabled = true)
        )
        val policyBindingRepo = mock(AuthnFlowPolicyBindingRepository::class.java)
        `when`(policyBindingRepo.listByFlow(flowId)).thenReturn(emptyList())
        `when`(policyBindingRepo.listByStageBinding(bIdentId)).thenReturn(emptyList())

        val sysClient = OidcClientApplicationRow(
            uuid = "app-sys-uuid",
            name = "System Login Client",
            clientId = "system-login-client",
            tenantId = 1L,
            defaultSpaceCode = "default",
            isCrossTenant = true,
            type = "SPA",
        )
        val sysSpace = SpaceEntity(id = 10L, uuid = "space-sys-uuid", tenantId = 1L, code = "default", status = 1)
        `when`(oidcClientDirectory.findByClientId("system-login-client")).thenReturn(sysClient)
        `when`(spaceRepository.findSpaceByCode(1L, "default")).thenReturn(sysSpace)
        `when`(spaceRepository.findSpaceById(10L)).thenReturn(sysSpace)
        `when`(connectorConfigService.listEnabled(10L, null)).thenReturn(emptyList())
        `when`(spaceFeatureService.isFeatureEnabled(10L, Feature.SELF_REGISTRATION)).thenReturn(true)

        val localEngine = FlowEngine(
            store = InMemoryFlowSessionStore(),
            bindingLoader = FlowBindingLoader(stageBindingRepo, stageRepo, policyBindingRepo, mock(AuthnPolicyRepository::class.java)),
            resolver = FlowResolver(flowRepo, mock(AuthnAppFlowBindingRepository::class.java)) { null },
            executors = emptyMap(),
            policyEvaluator = FlowPolicyEvaluator(),
            membershipBaseService = membershipBaseService,
            tenantService = tenantService,
            mfaService = mfaService,
            tokenService = tokenService,
            eventPublisher = mock(ApplicationEventPublisher::class.java),
            props = FlowEngineProperties(),
            loginAttemptTracker = mock(RedisLoginAttemptTracker::class.java),
            loginAttemptService = mock(ILoginAttemptService::class.java),
            loginSecurityProperties = LoginSecurityProperties(),
            loginOptionsPort = SpaceScopedLoginOptionsPort(spaceRepository, connectorConfigService),
            oidcClientDirectory = oidcClientDirectory,
            spaceRepository = spaceRepository,
            systemConfigService = realSystemConfigService,
            spaceFeatureService = spaceFeatureService,
        )

        // Pollute RequestContext with non-system tenant & space
        RequestContext.setTenant(10L, "acme")
        RequestContext.setSpaceId(101L)

        val started = localEngine.start(FlowInstanceCreateReq(clientId = "system-login-client"))
        assertTrue(started.currentStage!!.payload.selfSignupEnabled)
        assertEquals(10L, RequestContext.getTenantId())
        assertEquals("acme", RequestContext.getTenantCode())
        assertEquals(101L, RequestContext.getSpaceId())
    }
}
