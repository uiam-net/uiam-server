package net.uiam.agent.service.impl

import tools.jackson.databind.json.JsonMapper
import net.uiam.core.domain.enums.ErrorCodeEnum
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.DisplayName
import org.junit.jupiter.api.Nested
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.ArgumentCaptor
import org.mockito.Mockito
import org.mockito.Mockito.`when` as whenever
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.times
import org.mockito.Mockito.verify
import org.mockito.Mockito.verifyNoInteractions
import org.springframework.context.ApplicationEventPublisher
import org.springframework.http.HttpStatus
import net.uiam.agent.domain.entity.AgentIdentityEntity
import net.uiam.agent.domain.entity.AgentTemplateEntity
import net.uiam.agent.domain.event.AgentLifecycleEvent
import net.uiam.agent.domain.req.AgentInstantiateReq
import net.uiam.agent.event.AgentWebhookEventListener
import net.uiam.agent.repository.AgentIdentityRepository
import net.uiam.agent.repository.AgentTemplateRepository
import net.uiam.authn.domain.req.ApplicationCreateReq
import net.uiam.authn.domain.resp.ApplicationResp
import net.uiam.authn.domain.resp.ApplicationSecretResp
import net.uiam.authn.service.IApplicationAdminService
import net.uiam.authz.service.IRoleService
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.event.MembershipUpdatedEvent
import net.uiam.core.domain.enums.TenantQuotaTypeEnum
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.repository.TenantRepository
import net.uiam.core.service.identity.IMembershipBaseService
import net.uiam.core.service.impl.WebhookServiceImpl
import net.uiam.core.service.system.ITenantQuotaService
import tech.zhenbei.unilibs.rest.problem.ProblemException
import java.time.OffsetDateTime
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * [AgentServiceImpl] + [AgentWebhookEventListener] 安全验收测试（P6 Task 12）。
 *
 * 汇总 M.2 安全断言清单（brief 为权威，逐条一个 @Test）：
 * 1. PENDING 登记行：instantiate 不携带 AIC → 登记行 aicStatus=PENDING 且
 *    [AgentIdentityEntity.isRegistered] 为 false——签发侧 `assertAicRegistered`
 *    fail-closed（P5 已测拦截本身）的数据前提；
 * 2. `allow_delegation=false` 模板实例化 → 登记行 allowDelegation=false
 *    （token-exchange 的 40308 拦截在 P8 delegated 深度治理处接线）；
 * 3. quota 满 → `QUOTA_EXCEEDED(40310)`，且不创建应用、不落登记行；
 * 4. owner 禁用端到端 mock 链：MembershipUpdatedEvent → listener → ORPHANED
 *    持久化 + `agent.orphaned` 发布；不撤存量 token、不动 application
 *    （application 治理服务不在 hook 依赖图内）；
 * 5. suspend → `suspendApplication("777")` 恰一次（其实现自带断流）；activate →
 *    `activateApplication("777")` 恰一次；ORPHANED hook → 不调用任何 admin 方法；
 * 6. retire → `suspendApplication` 一次 + SA membership 停用一次；
 * 7. rotateCredentials 一次性 secret 只存在于响应对象——事件对象绝不携带明文。
 *
 * 协作对象全部用原生 Mockito mock（同 AgentServiceImplTest/AgentLifecycleTest/
 * AgentOrphanHookTest：不引 mockito-kotlin，matcher 以 elvis 占位值兜底 Kotlin
 * 非空参数）。
 *
 * @author UIAM Team
 * @since 2026-09-06
 */
@DisplayName("AgentSecurityAcceptance - Agent 主体安全验收（P6 Task 12）")
class AgentSecurityAcceptanceTest {

    // ===== [AgentServiceImpl] 协作对象 =====
    private val templateRepository: AgentTemplateRepository = Mockito.mock(AgentTemplateRepository::class.java)
    private val identityRepository: AgentIdentityRepository = Mockito.mock(AgentIdentityRepository::class.java)
    private val applicationAdminService: IApplicationAdminService =
        Mockito.mock(IApplicationAdminService::class.java)
    private val roleService: IRoleService = Mockito.mock(IRoleService::class.java)
    private val quotaService: ITenantQuotaService = Mockito.mock(ITenantQuotaService::class.java)
    private val eventPublisher: ApplicationEventPublisher = Mockito.mock(ApplicationEventPublisher::class.java)
    private val tenantRepository: TenantRepository = Mockito.mock(TenantRepository::class.java)
    private val membershipBaseService: IMembershipBaseService = Mockito.mock(IMembershipBaseService::class.java)

    private val service = AgentServiceImpl(
        agentTemplateRepository = templateRepository,
        agentIdentityRepository = identityRepository,
        applicationAdminService = applicationAdminService,
        roleService = roleService,
        quotaService = quotaService,
        eventPublisher = eventPublisher,
        tenantRepository = tenantRepository,
        membershipBaseService = membershipBaseService
    )

    // ===== [AgentWebhookEventListener]（owner 离职 hook）协作对象 =====
    // hook 只依赖 membership/agent 两个仓储；applicationAdminService 是本测试
    // 共享的 spy 断言点——hook 不可能调用它（不在构造依赖内），调用即失败。
    private val webhookService = mock(WebhookServiceImpl::class.java)
    private val membershipRepository = mock(MembershipRepository::class.java)
    private val hookIdentityRepository = mock(AgentIdentityRepository::class.java)
    private val listener = AgentWebhookEventListener(
        webhookService,
        JsonMapper.builder().findAndAddModules().build(),
        membershipRepository,
        hookIdentityRepository
    )

    /** ACPs-spec-AIC v02.01 规范示例（实体 AIC，同 AgentServiceImplTest） */
    private val entityAic = "1.2.156.3088.1.1.34C2.478BDF.3GF546.0JU4"

    private val oneTimeSecret = "acceptance-one-time-secret"

    @BeforeEach
    fun setUp() {
        RequestContext.setTenant(1L, "tenant-one")
        RequestContext.setSpaceId(1L)
        RequestContext.setUserId(9L)
    }

    @AfterEach
    fun tearDown() {
        RequestContext.clear()
    }

    // ================================ 测试夹具 ================================

    private fun req(
        templateUuid: String = "tpl-uuid",
        agentCode: String? = "sales-bot",
        displayName: String? = "销售机器人",
        description: String? = "负责销售线索跟进",
        ownerTeamUuid: String = "team-uuid",
        ownerUserUuid: String = "user-uuid",
        aic: String? = entityAic,
        externalAgentSystem: String? = "lexcorp",
        externalAgentId: String? = "ext-1"
    ) = AgentInstantiateReq(
        templateUuid = templateUuid,
        agentCode = agentCode,
        displayName = displayName,
        description = description,
        ownerTeamUuid = ownerTeamUuid,
        ownerUserUuid = ownerUserUuid,
        aic = aic,
        externalAgentSystem = externalAgentSystem,
        externalAgentId = externalAgentId
    )

    private fun template(
        allowDelegation: Boolean = false,
        maxDelegationDepth: Int = 3,
        riskLevel: String? = AgentTemplateEntity.RISK_MEDIUM,
        status: Int? = 1
    ) = AgentTemplateEntity(
        id = 99L,
        uuid = "tpl-uuid",
        tenantId = 0L,
        code = "data-export",
        name = "数据导出服务",
        version = "1.0.0",
        roleIds = "[11,22]",
        scopes = "[\"openid\",\"profile\"]",
        allowDelegation = allowDelegation,
        maxDelegationDepth = maxDelegationDepth,
        riskLevel = riskLevel,
        status = status
    )

    private fun secretResp() = ApplicationSecretResp(
        id = "app-uuid",
        internalId = 777L,
        clientId = "agent-sales-bot",
        clientSecret = oneTimeSecret
    )

    private fun appResp() = ApplicationResp(
        id = "app-uuid",
        code = "agent-sales-bot",
        name = "销售机器人",
        description = null,
        appType = "SERVICE",
        clientId = "agent-sales-bot",
        redirectUris = emptyList(),
        grantTypes = listOf("client_credentials"),
        scopes = listOf("openid"),
        tokenEndpointAuthMethod = "client_secret_post",
        protocol = "OIDC",
        status = "SUSPENDED",
        logoUrl = null,
        homeUrl = null,
        privacyUrl = null,
        termsUrl = null,
        approvalNotes = null,
        createdAt = OffsetDateTime.now(),
        updatedAt = OffsetDateTime.now()
    )

    /** 生命周期路径用的登记行（同 AgentLifecycleTest.agent） */
    private fun agentRow(
        lifecycleStatus: String = AgentIdentityEntity.LIFECYCLE_ACTIVE
    ) = AgentIdentityEntity(
        id = 99L,
        uuid = "agent-uuid",
        tenantId = 1L,
        applicationId = 777L,
        aic = entityAic,
        aicStatus = AgentIdentityEntity.STATUS_REGISTERED,
        lifecycleStatus = lifecycleStatus,
        ownerTeamId = 5L,
        ownerUserId = 6L,
        agentCode = "sales-bot"
    )

    /** IdentityBaseServiceImpl.disableWithMemberships 离职路径发布的事件形状（同 AgentOrphanHookTest） */
    private fun membershipDisabledEvent() = MembershipUpdatedEvent(
        membershipId = 555L,
        membershipUuid = "membership-uuid",
        tenantId = 1L,
        spaceId = 100L,
        tenantCode = "tenant-one",
        username = "sales-bot-sa",
        changes = mapOf("status" to mapOf("from" to 1, "to" to 0))
    )

    private fun saMembership() = MembershipEntity(
        id = 555L,
        uuid = "membership-uuid",
        tenantId = 1L,
        spaceId = 100L,
        username = "sales-bot-sa",
        memberType = MembershipEntity.MEMBER_TYPE_SERVICE_ACCOUNT,
        status = MembershipEntity.STATUS_DISABLED,
        applicationId = 777L
    )

    private fun plainCreateReq(): ApplicationCreateReq = ApplicationCreateReq(
        code = "placeholder",
        name = "placeholder",
        description = null,
        appType = "SERVICE",
        logoUrl = null,
        homeUrl = null,
        privacyUrl = null,
        termsUrl = null
    )

    private fun plainIdentityEntity(): AgentIdentityEntity = AgentIdentityEntity()

    private fun plainLifecycleEvent(): AgentLifecycleEvent =
        AgentLifecycleEvent("agent.created", "", null, 1L, null, 0L, null, null)

    private fun anyString(): String = org.mockito.ArgumentMatchers.anyString() ?: ""

    private fun anyCreateReq(): ApplicationCreateReq =
        org.mockito.ArgumentMatchers.any(ApplicationCreateReq::class.java) ?: plainCreateReq()

    private fun anyIdentityEntity(): AgentIdentityEntity =
        org.mockito.ArgumentMatchers.any(AgentIdentityEntity::class.java) ?: plainIdentityEntity()

    /** 实例化成功路径基线桩（同 AgentServiceImplTest.stubHappyPath）。 */
    private fun stubInstantiatePath(tmpl: AgentTemplateEntity = template()) {
        whenever(templateRepository.findByUuid("tpl-uuid")).thenReturn(tmpl)
        whenever(identityRepository.ownerTeamIdByUuid("team-uuid")).thenReturn(5L)
        whenever(identityRepository.ownerUserIdByUuid("user-uuid")).thenReturn(6L)
        whenever(applicationAdminService.createApplication(anyString(), anyCreateReq())).thenReturn(secretResp())
        whenever(applicationAdminService.findServiceAccountMembershipId("777")).thenReturn(555L)
        whenever(identityRepository.nextId()).thenReturn(100L)
    }

    /** 生命周期操作基线桩：uuid → 登记行。 */
    private fun stubLifecycleRow(lifecycleStatus: String) {
        whenever(identityRepository.findByUuid("agent-uuid")).thenReturn(agentRow(lifecycleStatus))
    }

    /** owner 离职 hook 命中桩：SA membership 回查 + 登记行定位 + owner uuid 反解。 */
    private fun stubResolvableOrphanAgent(lifecycleStatus: String = AgentIdentityEntity.LIFECYCLE_ACTIVE) {
        whenever(membershipRepository.findMembershipByIdUnscoped(555L)).thenReturn(saMembership())
        whenever(hookIdentityRepository.findByApplicationId(777L)).thenReturn(agentRow(lifecycleStatus))
        whenever(hookIdentityRepository.ownerTeamUuidById(5L)).thenReturn("team-uuid")
        whenever(hookIdentityRepository.ownerUserUuidById(6L)).thenReturn("user-uuid")
    }

    /** 捕获实例化落库的登记行（insert 全参数 captor，elvis 兜底纯构造对象）。 */
    private fun capturedInsertedEntity(): AgentIdentityEntity {
        val captor = ArgumentCaptor.forClass(AgentIdentityEntity::class.java)
        verify(identityRepository).insert(captor.capture() ?: plainIdentityEntity())
        return captor.value
    }

    /** 捕获发布到的生命周期事件。 */
    private fun publishedLifecycleEvent(): AgentLifecycleEvent {
        val captor = ArgumentCaptor.forClass(AgentLifecycleEvent::class.java)
        verify(eventPublisher).publishEvent(captor.capture() ?: plainLifecycleEvent())
        return captor.value
    }

    /** 捕获 hook 推送的 webhook 事件名（publishEvent 全参 captor，all-or-none）。 */
    private fun capturedWebhookEventType(): String {
        val eventCaptor = ArgumentCaptor.forClass(String::class.java)
        val tenantCaptor = ArgumentCaptor.forClass(Long::class.java)
        val spaceCaptor = ArgumentCaptor.forClass(Long::class.java)
        @Suppress("UNCHECKED_CAST")
        val payloadCaptor = ArgumentCaptor.forClass(Map::class.java) as ArgumentCaptor<Map<String, Any?>>
        verify(webhookService).publishEvent(
            eventCaptor.capture() ?: "",
            tenantCaptor.capture() ?: 0L,
            spaceCaptor.capture() ?: 0L,
            payloadCaptor.capture() ?: emptyMap()
        )
        return eventCaptor.value
    }

    // ================================ ① PENDING fail-closed ================================

    @Nested
    @DisplayName("① PENDING 登记行 → 签发侧 fail-closed 的数据前提")
    inner class AicPendingFailClosed {

        @Test
        fun `无 AIC 实例化 → 登记行 aicStatus=PENDING 且 isRegistered=false`() {
            stubInstantiatePath()

            service.instantiate(req(aic = null, externalAgentSystem = null, externalAgentId = null))

            // findAgentRegistration 等价行：PENDING 状态在实体上原样可读，签发侧据此拒发
            val row = capturedInsertedEntity()
            assertEquals(AgentIdentityEntity.STATUS_PENDING, row.aicStatus)
            assertNull(row.aic)
            assertFalse(row.isRegistered())
            // 对照组：REGISTERED 行才是 isRegistered——拦截精确针对非 REGISTERED，而非全量拒发
            assertTrue(
                row.copy(aic = entityAic, aicStatus = AgentIdentityEntity.STATUS_REGISTERED).isRegistered()
            )
        }
    }

    // ================================ ② allow_delegation 带入 ================================

    @Nested
    @DisplayName("② allow_delegation=false 模板 → 登记行 allowDelegation=false")
    inner class AllowDelegationPropagation {

        @Test
        fun `allow_delegation=false 模板实例化 → 登记行 allowDelegation=false`() {
            stubInstantiatePath(tmpl = template(allowDelegation = false, maxDelegationDepth = 3))

            service.instantiate(req())

            val row = capturedInsertedEntity()
            assertEquals(false, row.allowDelegation)
            assertEquals(3, row.maxDelegationDepth)
        }
    }

    // ================================ ③ 配额上限 ================================

    @Nested
    @DisplayName("③ quota 满 → QUOTA_EXCEEDED(40310)")
    inner class QuotaExceeded {

        @Test
        fun `配额已满返回 40310 且不创建应用不落登记行`() {
            whenever(templateRepository.findByUuid("tpl-uuid")).thenReturn(template())
            whenever(quotaService.checkQuotaOrThrow(1L, TenantQuotaTypeEnum.AGENT)).thenThrow(
                ProblemException(ErrorCodeEnum.QUOTA_EXCEEDED.problemCode, "租户数字员工配额已满")
            )

            val ex = assertThrows<ProblemException> { service.instantiate(req()) }

            assertEquals(ErrorCodeEnum.QUOTA_EXCEEDED.problemCode, ex.code)
            verify(applicationAdminService, never()).createApplication(anyString(), anyCreateReq())
            verify(identityRepository, never()).insert(anyIdentityEntity())
        }
    }

    // ================================ ④ owner 禁用 → ORPHANED ================================

    @Nested
    @DisplayName("④ owner 禁用端到端 mock 链 → ORPHANED 持久化，不动 token/application")
    inner class OwnerDisabledOrphaned {

        @Test
        fun `禁用事件流经 listener → ORPHANED 持久化并发布 agent-orphaned 且零 application 变更`() {
            stubResolvableOrphanAgent()

            listener.onMembershipDisabled(membershipDisabledEvent())

            // ORPHANED 持久化：仅治理列被改写，id/applicationId/aicStatus 原样保留
            // （E.4：只冻结新签发——不撤存量 token、不动 application）
            val captor = ArgumentCaptor.forClass(AgentIdentityEntity::class.java)
            verify(hookIdentityRepository, times(1)).update(captor.capture() ?: plainIdentityEntity())
            val updated = captor.value
            assertEquals(AgentIdentityEntity.LIFECYCLE_ORPHANED, updated.lifecycleStatus)
            assertEquals(99L, updated.id)
            assertEquals(777L, updated.applicationId)
            assertEquals(AgentIdentityEntity.STATUS_REGISTERED, updated.aicStatus)

            assertEquals("agent.orphaned", capturedWebhookEventType())
            // application 治理服务不在 hook 依赖图内：suspend/activate/token 入口零调用
            verifyNoInteractions(applicationAdminService)
        }
    }

    // ================================ ⑤ suspend / activate 联动 ================================

    @Nested
    @DisplayName("⑤ suspend/activate → application admin 恰一次；hook → 零调用")
    inner class SuspendActivateLinkage {

        @Test
        fun `suspend → suspendApplication(777) 恰一次（其实现自带断流）`() {
            stubLifecycleRow(AgentIdentityEntity.LIFECYCLE_ACTIVE)
            whenever(applicationAdminService.suspendApplication("777")).thenReturn(appResp())

            service.suspend("agent-uuid")

            verify(applicationAdminService, times(1)).suspendApplication("777")
        }

        @Test
        fun `activate → activateApplication(777) 恰一次`() {
            stubLifecycleRow(AgentIdentityEntity.LIFECYCLE_SUSPENDED)
            whenever(applicationAdminService.activateApplication("777")).thenReturn(appResp())

            service.activate("agent-uuid")

            verify(applicationAdminService, times(1)).activateApplication("777")
        }

        @Test
        fun `orphan hook 确实落库 ORPHANED 但不调用任何 application admin 方法`() {
            stubResolvableOrphanAgent()

            listener.onMembershipDisabled(membershipDisabledEvent())

            // hook 确实命中（非因 no-op 而零调用）
            val captor = ArgumentCaptor.forClass(AgentIdentityEntity::class.java)
            verify(hookIdentityRepository, times(1)).update(captor.capture() ?: plainIdentityEntity())
            assertEquals(AgentIdentityEntity.LIFECYCLE_ORPHANED, captor.value.lifecycleStatus)
            // suspendApplication 与 activateApplication 一次都不发生
            verifyNoInteractions(applicationAdminService)
        }
    }

    // ================================ ⑥ retire 联动 ================================

    @Nested
    @DisplayName("⑥ retire → suspendApplication 一次 + SA membership 停用一次")
    inner class RetireLinkage {

        @Test
        fun `retire 联动 suspendApplication 一次与 membership 停用一次`() {
            stubLifecycleRow(AgentIdentityEntity.LIFECYCLE_ACTIVE)
            whenever(applicationAdminService.suspendApplication("777")).thenReturn(appResp())
            whenever(applicationAdminService.findServiceAccountMembershipId("777")).thenReturn(555L)

            service.retire("agent-uuid")

            verify(applicationAdminService, times(1)).suspendApplication("777")
            verify(membershipBaseService, times(1)).update(
                555L,
                MembershipEntity.MEMBER_TYPE_SERVICE_ACCOUNT,
                MembershipEntity.STATUS_DISABLED
            )
        }
    }

    // ================================ ⑦ secret 绝不入事件 ================================

    @Nested
    @DisplayName("⑦ rotateCredentials 一次性 secret 绝不进入事件对象")
    inner class RotateCredentialsSecret {

        @Test
        fun `secret 只在响应对象中且事件对象绝不携带明文`() {
            stubLifecycleRow(AgentIdentityEntity.LIFECYCLE_ACTIVE)
            whenever(applicationAdminService.resetSecret("777")).thenReturn(secretResp())

            val resp = service.rotateCredentials("agent-uuid")

            assertEquals("agent-sales-bot", resp.clientId)
            assertEquals(oneTimeSecret, resp.clientSecret)
            val event = publishedLifecycleEvent()
            assertEquals("agent.credentials-rotated", event.eventType)
            assertTrue(!event.toString().contains(oneTimeSecret))
        }
    }
}
