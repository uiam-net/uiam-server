package net.uiam.authn.flow

import jakarta.servlet.http.HttpServletRequest
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.assertEquals
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import net.uiam.authn.config.LoginSecurityProperties
import net.uiam.authn.flow.controller.FlowInstanceController
import net.uiam.authn.flow.domain.entity.AuthnFlowEntity
import net.uiam.authn.flow.domain.entity.AuthnFlowStageBindingEntity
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
import net.uiam.authn.flow.stage.TenantSelectionStageExecutor
import net.uiam.authn.flow.store.FlowEngineProperties
import net.uiam.authn.flow.store.InMemoryFlowSessionStore
import net.uiam.authn.service.ICredentialBaseService
import net.uiam.authn.service.ILoginAttemptService
import net.uiam.authn.service.ITokenService
import net.uiam.authn.service.OidcClientApplicationRow
import net.uiam.authn.service.OidcClientDirectory
import net.uiam.authn.service.impl.CrossTenantCredentialDiscovery
import net.uiam.authn.support.FlowCreationRateLimiter
import net.uiam.authn.tracker.RedisLoginAttemptTracker
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.entity.SpaceEntity
import net.uiam.core.domain.resp.TenantResp
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.repository.SpaceRepository
import net.uiam.core.service.identity.IMembershipBaseService
import net.uiam.core.service.system.ITenantBaseService
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * FlowEngine IDENTIFICATION stage × 透传认证 503 语义（task-8）：
 *
 * 身份源不可达（identity_source_unreachable）经 [CrossTenantCredentialDiscovery] →
 * [IdentificationStageExecutor] → 引擎原样上抛；引擎的防爆破计数只认
 * INVALID_CREDENTIALS（FlowEngine.executeStage catch 块口径），503 不是凭据失败，
 * 不得计入 loginAttemptTracker.loginFailed。
 *
 * @author UIAM Team
 */
class FlowEnginePassThroughTest {

    private val flowId = 9001780000000000001L
    private val flowSlug = "default-authentication"
    private val stageIdentId = 9001780000000000011L
    private val bIdentId = 9001780000000000031L
    private val bIdentUuid = "0198aaaa-7f01-7def-9002-000000000031"

    private lateinit var membershipRepository: MembershipRepository
    private lateinit var credentialService: ICredentialBaseService
    private lateinit var tenantService: ITenantBaseService
    private lateinit var loginAttemptTracker: RedisLoginAttemptTracker
    private lateinit var controller: FlowInstanceController

    @BeforeTest
    fun setUp() {
        RequestContext.clear()

        val flowRepo = mock(AuthnFlowRepository::class.java)
        `when`(flowRepo.findSystemBySlug(flowSlug)).thenReturn(
            AuthnFlowEntity(
                id = flowId,
                uuid = "0198aaaa-7f01-7def-9002-000000000001",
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
                AuthnFlowStageBindingEntity(
                    id = bIdentId, uuid = bIdentUuid, tenantId = 0,
                    flowId = flowId, stageId = stageIdentId, orderNum = 10,
                )
            )
        )

        val stageRepo = mock(AuthnStageRepository::class.java)
        `when`(stageRepo.findById(stageIdentId)).thenReturn(
            AuthnStageEntity(
                id = stageIdentId, uuid = "stage-ident", tenantId = 0,
                name = "账密识别", stageType = StageTypeEnum.IDENTIFICATION.name, enabled = true,
            )
        )

        val policyBindingRepo = mock(AuthnFlowPolicyBindingRepository::class.java)
        `when`(policyBindingRepo.listByFlow(flowId)).thenReturn(emptyList())
        `when`(policyBindingRepo.listByStageBinding(bIdentId)).thenReturn(emptyList())

        val oidcClientDirectory = mock(OidcClientDirectory::class.java)
        `when`(oidcClientDirectory.findByClientId("system-login-client")).thenReturn(
            OidcClientApplicationRow(
                uuid = "app-sys-uuid",
                name = "System Login Client",
                clientId = "system-login-client",
                tenantId = 1L,
                defaultSpaceCode = "default",
                isCrossTenant = true,
                type = "SPA",
            )
        )

        val spaceRepository = mock(SpaceRepository::class.java)
        val sysSpace = SpaceEntity(id = 10L, uuid = "space-sys-uuid", tenantId = 1L, code = "default", status = 1)
        `when`(spaceRepository.findSpaceByCode(1L, "default")).thenReturn(sysSpace)
        `when`(spaceRepository.findSpaceById(10L)).thenReturn(sysSpace)

        membershipRepository = mock(MembershipRepository::class.java)
        credentialService = mock(ICredentialBaseService::class.java)
        tenantService = mock(ITenantBaseService::class.java)
        loginAttemptTracker = mock(RedisLoginAttemptTracker::class.java)

        val discovery = CrossTenantCredentialDiscovery(
            membershipRepository, tenantService, credentialService, loginAttemptTracker
        )

        val engine = FlowEngine(
            store = InMemoryFlowSessionStore(),
            bindingLoader = FlowBindingLoader(
                stageBindingRepo, stageRepo, policyBindingRepo, mock(AuthnPolicyRepository::class.java)
            ),
            resolver = FlowResolver(flowRepo, mock(AuthnAppFlowBindingRepository::class.java)) { null },
            executors = mapOf(
                StageTypeEnum.IDENTIFICATION to IdentificationStageExecutor(discovery, tenantService),
                StageTypeEnum.TENANT_SELECTION to TenantSelectionStageExecutor(),
            ),
            policyEvaluator = FlowPolicyEvaluator(),
            membershipBaseService = mock(IMembershipBaseService::class.java),
            tenantService = tenantService,
            mfaService = mock(net.uiam.authn.service.IMfaService::class.java),
            tokenService = mock(ITokenService::class.java),
            eventPublisher = mock(org.springframework.context.ApplicationEventPublisher::class.java),
            props = FlowEngineProperties(),
            loginAttemptTracker = loginAttemptTracker,
            loginAttemptService = mock(ILoginAttemptService::class.java),
            loginSecurityProperties = LoginSecurityProperties(),
            loginOptionsPort = SpaceScopedLoginOptionsPort(
                spaceRepository,
                mock(net.uiam.connector.core.service.ConnectorConfigService::class.java),
            ),
            oidcClientDirectory = oidcClientDirectory,
            spaceRepository = spaceRepository,
            systemConfigService = mock(net.uiam.core.service.ISystemConfigService::class.java),
            spaceFeatureService = mock(net.uiam.core.service.space.ISpaceFeatureService::class.java),
        )
        controller = FlowInstanceController(engine, mock(FlowCreationRateLimiter::class.java))
    }

    @AfterTest
    fun tearDown() {
        RequestContext.clear()
    }

    @Test
    fun `identity source unreachable surfaces unchanged through the identification stage`() {
        val started = controller.start(
            FlowInstanceCreateReq(clientId = "system-login-client"), mock(HttpServletRequest::class.java)
        )
        assertEquals("PENDING", started.state)

        val bobGlobex = MembershipEntity(id = 202L, tenantId = 20L, identityId = 9002L, username = "bob", status = 1)
        `when`(membershipRepository.listMembershipsByUsername("bob")).thenReturn(listOf(bobGlobex))
        `when`(membershipRepository.listMembershipsByEmail("bob")).thenReturn(emptyList())
        `when`(membershipRepository.listMembershipsByPhone("bob")).thenReturn(emptyList())
        `when`(tenantService.getById(20L)).thenReturn(
            TenantResp(id = "t-globex", internalId = 20L, code = "globex", name = "Globex", status = 1)
        )
        // 批量验密命中透传认证：身份源不可达以 503 ProblemException 上抛（非凭据失败）
        `when`(credentialService.verifyPasswordAcrossMemberships(listOf(202L), "pw")).thenThrow(
            ProblemException("identity_source_unreachable", detail = "源不在线")
        )

        val ex = assertThrows<ProblemException> {
            controller.executeStage(
                started.flowToken,
                started.currentStage!!.bindingUuid,
                StageExecuteReq(identifier = "bob", password = "pw"),
            )
        }

        assertEquals("identity_source_unreachable", ex.code, "503 必须原样透出，不得折算为凭据错误")
        verify(loginAttemptTracker, never()).loginFailed("bob")
    }
}
