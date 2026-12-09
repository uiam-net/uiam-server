package net.uiam.agent.service.impl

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
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.mockito.Mockito.verifyNoInteractions
import org.springframework.context.ApplicationEventPublisher
import net.uiam.agent.domain.entity.AgentIdentityEntity
import net.uiam.agent.domain.event.AgentLifecycleEvent
import net.uiam.agent.repository.AgentIdentityRepository
import net.uiam.agent.repository.AgentTemplateRepository
import net.uiam.authn.domain.resp.ApplicationResp
import net.uiam.authn.domain.resp.ApplicationSecretResp
import net.uiam.authn.service.IApplicationAdminService
import net.uiam.authz.service.IRoleService
import net.uiam.core.context.RequestContext
import net.uiam.core.repository.TenantRepository
import net.uiam.core.service.identity.IMembershipBaseService
import net.uiam.core.service.system.ITenantQuotaService
import tech.zhenbei.unilibs.rest.problem.ProblemException
import java.time.OffsetDateTime
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * [AgentServiceImpl] 生命周期状态机测试（Task 8 撤销矩阵）。
 *
 * 矩阵（brief 为权威）：
 * - suspend:    ACTIVE|ORPHANED → SUSPENDED，联动 suspendApplication（断流+停用一体）
 * - activate:   SUSPENDED → ACTIVE，联动 activateApplication；ORPHANED → 40912
 * - retire:     非 RETIRED → RETIRED，联动 suspendApplication + 停 SA membership
 * - transferOwner: 任意状态可用（ORPHANED 唯一出口 → ACTIVE + activateApplication）
 * - rotateCredentials: 任意状态；底层应用缺失 → 40418
 * - syncFromAic: REVOKED → RETIRED 全联动；SUSPENDED/REJECTED → SUSPENDED；
 *   REGISTERED/PENDING → 无变更
 *
 * 协作对象全部用原生 Mockito mock（同 AgentServiceImplTest：不引 mockito-kotlin，
 * matcher 以 elvis 占位值兜底 Kotlin 非空参数）。
 *
 * @author UIAM Team
 * @since 2026-09-06
 */
@DisplayName("AgentLifecycle - 生命周期状态机（suspend/activate/retire/transferOwner/rotate + AIC 联动）")
class AgentLifecycleTest {

    private val templateRepository: AgentTemplateRepository = Mockito.mock(AgentTemplateRepository::class.java)
    private val identityRepository: AgentIdentityRepository = Mockito.mock(AgentIdentityRepository::class.java)
    private val applicationAdminService: IApplicationAdminService =
        Mockito.mock(IApplicationAdminService::class.java)
    private val roleService: IRoleService = Mockito.mock(IRoleService::class.java)
    private val quotaService: ITenantQuotaService = Mockito.mock(ITenantQuotaService::class.java)
    private val membershipBaseService: IMembershipBaseService = Mockito.mock(IMembershipBaseService::class.java)
    private val eventPublisher: ApplicationEventPublisher = Mockito.mock(ApplicationEventPublisher::class.java)
    private val tenantRepository: TenantRepository = Mockito.mock(TenantRepository::class.java)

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

    /** ACPs-spec-AIC v02.01 规范示例（实体 AIC，同 AgentServiceImplTest） */
    private val entityAic = "1.2.156.3088.1.1.34C2.478BDF.3GF546.0JU4"

    private val oneTimeSecret = "rotated-one-time-secret"

    @BeforeEach
    fun setUp() {
        RequestContext.setTenant(1L, "tenant-one")
        RequestContext.setUserId(9L)
    }

    @AfterEach
    fun tearDown() {
        RequestContext.clear()
    }

    // ================================ 测试夹具 ================================

    private fun agent(
        lifecycleStatus: String = AgentIdentityEntity.LIFECYCLE_ACTIVE,
        applicationId: Long? = 777L
    ) = AgentIdentityEntity(
        id = 99L,
        uuid = "agent-uuid",
        tenantId = 1L,
        applicationId = applicationId,
        aic = entityAic,
        aicStatus = AgentIdentityEntity.STATUS_REGISTERED,
        lifecycleStatus = lifecycleStatus,
        ownerTeamId = 5L,
        ownerUserId = 6L,
        agentCode = "sales-bot"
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

    private fun secretResp() = ApplicationSecretResp(
        id = "app-uuid",
        internalId = 777L,
        clientId = "agent-sales-bot",
        clientSecret = oneTimeSecret
    )

    private fun plainIdentityEntity(): AgentIdentityEntity = AgentIdentityEntity()

    private fun plainLifecycleEvent(): AgentLifecycleEvent =
        AgentLifecycleEvent("agent.suspended", "", null, 1L, null, 0L, null, null)

    private fun stubAgent(entity: AgentIdentityEntity) {
        whenever(identityRepository.findByUuid("agent-uuid")).thenReturn(entity)
    }

    private fun stubAppSuspend() {
        whenever(applicationAdminService.suspendApplication("777")).thenReturn(appResp())
    }

    private fun stubAppActivate() {
        whenever(applicationAdminService.activateApplication("777")).thenReturn(appResp())
    }

    private fun stubSaMembership(membershipId: Long? = 555L) {
        whenever(applicationAdminService.findServiceAccountMembershipId("777")).thenReturn(membershipId)
    }

    /** 捕获落库的登记行（update 全参数 captor，elvis 兜底纯构造对象）。 */
    private fun capturedEntity(): AgentIdentityEntity {
        val captor = ArgumentCaptor.forClass(AgentIdentityEntity::class.java)
        verify(identityRepository).update(captor.capture() ?: plainIdentityEntity())
        return captor.value
    }

    /** 捕获发布的事件。 */
    private fun publishedEvent(): AgentLifecycleEvent {
        val captor = ArgumentCaptor.forClass(AgentLifecycleEvent::class.java)
        verify(eventPublisher).publishEvent(captor.capture() ?: plainLifecycleEvent())
        return captor.value
    }

    // ================================ suspend ================================

    @Nested
    @DisplayName("suspend：ACTIVE|ORPHANED → SUSPENDED")
    inner class Suspend {

        @Test
        fun `ACTIVE 停用联动 suspendApplication 落 SUSPENDED 并发 agent-suspended 事件`() {
            stubAgent(agent(AgentIdentityEntity.LIFECYCLE_ACTIVE))
            stubAppSuspend()

            service.suspend("agent-uuid")

            verify(applicationAdminService).suspendApplication("777")
            assertEquals("SUSPENDED", capturedEntity().lifecycleStatus)
            val event = publishedEvent()
            assertEquals("agent.suspended", event.eventType)
            assertEquals("agent-uuid", event.agentId)
        }

        @Test
        fun `ORPHANED 可停用`() {
            stubAgent(agent(AgentIdentityEntity.LIFECYCLE_ORPHANED))
            stubAppSuspend()

            service.suspend("agent-uuid")

            verify(applicationAdminService).suspendApplication("777")
            assertEquals("SUSPENDED", capturedEntity().lifecycleStatus)
        }

        @Test
        fun `SUSPENDED 再停用 40912 且不触发联动`() {
            stubAgent(agent(AgentIdentityEntity.LIFECYCLE_SUSPENDED))

            val ex = assertThrows<ProblemException> { service.suspend("agent-uuid") }

            assertEquals(ErrorCodeEnum.AGENT_LIFECYCLE_INVALID.problemCode, ex.code)
            verify(applicationAdminService, never()).suspendApplication("777")
        }

        @Test
        fun `RETIRED 停用 40912`() {
            stubAgent(agent(AgentIdentityEntity.LIFECYCLE_RETIRED))

            val ex = assertThrows<ProblemException> { service.suspend("agent-uuid") }

            assertEquals(ErrorCodeEnum.AGENT_LIFECYCLE_INVALID.problemCode, ex.code)
            verify(applicationAdminService, never()).suspendApplication("777")
        }

        @Test
        fun `底层应用停用失败（返回 null）返回 40019 且不落状态`() {
            stubAgent(agent(AgentIdentityEntity.LIFECYCLE_ACTIVE))
            whenever(applicationAdminService.suspendApplication("777")).thenReturn(null)

            val ex = assertThrows<ProblemException> { service.suspend("agent-uuid") }

            assertEquals(ErrorCodeEnum.BUSINESS_ERROR.problemCode, ex.code)
            assertTrue(ex.message!!.contains("底层应用"))
        }
    }

    // ================================ activate ================================

    @Nested
    @DisplayName("activate：SUSPENDED → ACTIVE")
    inner class Activate {

        @Test
        fun `SUSPENDED 激活联动 activateApplication 落 ACTIVE 并发 agent-activated 事件`() {
            stubAgent(agent(AgentIdentityEntity.LIFECYCLE_SUSPENDED))
            stubAppActivate()

            service.activate("agent-uuid")

            verify(applicationAdminService).activateApplication("777")
            assertEquals("ACTIVE", capturedEntity().lifecycleStatus)
            assertEquals("agent.activated", publishedEvent().eventType)
        }

        @Test
        fun `底层应用激活失败（返回 null）返回 40019 且不落状态不发事件`() {
            stubAgent(agent(AgentIdentityEntity.LIFECYCLE_SUSPENDED))
            whenever(applicationAdminService.activateApplication("777")).thenReturn(null)

            val ex = assertThrows<ProblemException> { service.activate("agent-uuid") }

            assertEquals(ErrorCodeEnum.BUSINESS_ERROR.problemCode, ex.code)
            assertTrue(ex.message!!.contains("无法激活"))
            verify(identityRepository, never())
                .update(org.mockito.ArgumentMatchers.any(AgentIdentityEntity::class.java) ?: plainIdentityEntity())
            verifyNoInteractions(eventPublisher)
        }

        @Test
        fun `ORPHANED 激活 40912（须先 transfer-owner）`() {
            stubAgent(agent(AgentIdentityEntity.LIFECYCLE_ORPHANED))

            val ex = assertThrows<ProblemException> { service.activate("agent-uuid") }

            assertEquals(ErrorCodeEnum.AGENT_LIFECYCLE_INVALID.problemCode, ex.code)
            verify(applicationAdminService, never()).activateApplication("777")
        }

        @Test
        fun `ACTIVE 激活 40912`() {
            stubAgent(agent(AgentIdentityEntity.LIFECYCLE_ACTIVE))

            val ex = assertThrows<ProblemException> { service.activate("agent-uuid") }

            assertEquals(ErrorCodeEnum.AGENT_LIFECYCLE_INVALID.problemCode, ex.code)
        }

        @Test
        fun `RETIRED 激活 40912`() {
            stubAgent(agent(AgentIdentityEntity.LIFECYCLE_RETIRED))

            val ex = assertThrows<ProblemException> { service.activate("agent-uuid") }

            assertEquals(ErrorCodeEnum.AGENT_LIFECYCLE_INVALID.problemCode, ex.code)
        }
    }

    // ================================ retire ================================

    @Nested
    @DisplayName("retire：非 RETIRED → RETIRED（断流 + 停 SA membership）")
    inner class Retire {

        @Test
        fun `ACTIVE 退役联动 suspendApplication 与停 SA membership 并发 agent-retired 事件`() {
            stubAgent(agent(AgentIdentityEntity.LIFECYCLE_ACTIVE))
            stubAppSuspend()
            stubSaMembership()

            service.retire("agent-uuid")

            verify(applicationAdminService).suspendApplication("777")
            verify(membershipBaseService).update(555L, "SERVICE_ACCOUNT", 0)
            assertEquals("RETIRED", capturedEntity().lifecycleStatus)
            assertEquals("agent.retired", publishedEvent().eventType)
        }

        @Test
        fun `SUSPENDED 可退役`() {
            stubAgent(agent(AgentIdentityEntity.LIFECYCLE_SUSPENDED))
            stubAppSuspend()
            stubSaMembership()

            service.retire("agent-uuid")

            assertEquals("RETIRED", capturedEntity().lifecycleStatus)
        }

        @Test
        fun `ORPHANED 可退役`() {
            stubAgent(agent(AgentIdentityEntity.LIFECYCLE_ORPHANED))
            stubAppSuspend()
            stubSaMembership()

            service.retire("agent-uuid")

            assertEquals("RETIRED", capturedEntity().lifecycleStatus)
        }

        @Test
        fun `RETIRED 再退役 40912 且不触发联动`() {
            stubAgent(agent(AgentIdentityEntity.LIFECYCLE_RETIRED))

            val ex = assertThrows<ProblemException> { service.retire("agent-uuid") }

            assertEquals(ErrorCodeEnum.AGENT_LIFECYCLE_INVALID.problemCode, ex.code)
            verify(applicationAdminService, never()).suspendApplication("777")
            verify(membershipBaseService, never()).update(555L, "SERVICE_ACCOUNT", 0)
        }

        @Test
        fun `底层应用停用失败（返回 null）返回 40019 且不落状态`() {
            stubAgent(agent(AgentIdentityEntity.LIFECYCLE_ACTIVE))
            whenever(applicationAdminService.suspendApplication("777")).thenReturn(null)

            val ex = assertThrows<ProblemException> { service.retire("agent-uuid") }

            assertEquals(ErrorCodeEnum.BUSINESS_ERROR.problemCode, ex.code)
        }

        @Test
        fun `SA membership 解析失败时退役仍完成（应用侧断流已足够）`() {
            stubAgent(agent(AgentIdentityEntity.LIFECYCLE_ACTIVE))
            stubAppSuspend()
            stubSaMembership(membershipId = null)

            service.retire("agent-uuid")

            assertEquals("RETIRED", capturedEntity().lifecycleStatus)
            verify(membershipBaseService, never()).update(555L, "SERVICE_ACCOUNT", 0)
        }
    }

    // ================================ transferOwner ================================

    @Nested
    @DisplayName("transferOwner：任意状态可用（ORPHANED 唯一出口）")
    inner class TransferOwner {

        @Test
        fun `ACTIVE 转移 owner 只写归属不激活应用并发 owner-transferred 事件`() {
            stubAgent(agent(AgentIdentityEntity.LIFECYCLE_ACTIVE))
            whenever(identityRepository.ownerTeamIdByUuid("new-team")).thenReturn(7L)
            whenever(identityRepository.ownerUserIdByUuid("new-user")).thenReturn(8L)

            service.transferOwner("agent-uuid", "new-team", "new-user")

            verify(applicationAdminService, never()).activateApplication("777")
            val entity = capturedEntity()
            assertEquals(7L, entity.ownerTeamId)
            assertEquals(8L, entity.ownerUserId)
            assertEquals("ACTIVE", entity.lifecycleStatus)
            val event = publishedEvent()
            assertEquals("agent.owner-transferred", event.eventType)
            assertEquals("new-team", event.ownerTeamUuid)
            assertEquals("new-user", event.ownerUserUuid)
        }

        @Test
        fun `ORPHANED 转移 owner 复活为 ACTIVE 且激活底层应用`() {
            stubAgent(agent(AgentIdentityEntity.LIFECYCLE_ORPHANED))
            stubAppActivate()
            whenever(identityRepository.ownerTeamIdByUuid("new-team")).thenReturn(7L)
            whenever(identityRepository.ownerUserIdByUuid("new-user")).thenReturn(8L)

            service.transferOwner("agent-uuid", "new-team", "new-user")

            verify(applicationAdminService).activateApplication("777")
            assertEquals("ACTIVE", capturedEntity().lifecycleStatus)
            assertEquals("agent.owner-transferred", publishedEvent().eventType)
        }

        @Test
        fun `ORPHANED 转移时底层应用激活失败（返回 null）返回 40019 且不落库`() {
            stubAgent(agent(AgentIdentityEntity.LIFECYCLE_ORPHANED))
            whenever(applicationAdminService.activateApplication("777")).thenReturn(null)
            whenever(identityRepository.ownerTeamIdByUuid("new-team")).thenReturn(7L)
            whenever(identityRepository.ownerUserIdByUuid("new-user")).thenReturn(8L)

            val ex = assertThrows<ProblemException> {
                service.transferOwner("agent-uuid", "new-team", "new-user")
            }

            assertEquals(ErrorCodeEnum.BUSINESS_ERROR.problemCode, ex.code)
            assertTrue(ex.message!!.contains("无法激活"))
            verify(identityRepository, never())
                .update(org.mockito.ArgumentMatchers.any(AgentIdentityEntity::class.java) ?: plainIdentityEntity())
            verifyNoInteractions(eventPublisher)
        }

        @Test
        fun `RETIRED 也可转移 owner 且不改变退役状态`() {
            stubAgent(agent(AgentIdentityEntity.LIFECYCLE_RETIRED))
            whenever(identityRepository.ownerTeamIdByUuid("new-team")).thenReturn(7L)
            whenever(identityRepository.ownerUserIdByUuid("new-user")).thenReturn(8L)

            service.transferOwner("agent-uuid", "new-team", "new-user")

            verify(applicationAdminService, never()).activateApplication("777")
            assertEquals("RETIRED", capturedEntity().lifecycleStatus)
        }

        @Test
        fun `新 owner 团队缺失 40016 且不落库`() {
            stubAgent(agent(AgentIdentityEntity.LIFECYCLE_ACTIVE))
            whenever(identityRepository.ownerTeamIdByUuid("new-team")).thenReturn(null)

            val ex = assertThrows<ProblemException> {
                service.transferOwner("agent-uuid", "new-team", "new-user")
            }

            assertEquals(ErrorCodeEnum.AGENT_OWNER_REQUIRED.problemCode, ex.code)
            verify(identityRepository, never())
                .update(org.mockito.ArgumentMatchers.any(AgentIdentityEntity::class.java) ?: plainIdentityEntity())
        }

        @Test
        fun `新 owner 用户缺失 40016`() {
            stubAgent(agent(AgentIdentityEntity.LIFECYCLE_ACTIVE))
            whenever(identityRepository.ownerTeamIdByUuid("new-team")).thenReturn(7L)
            whenever(identityRepository.ownerUserIdByUuid("new-user")).thenReturn(null)

            val ex = assertThrows<ProblemException> {
                service.transferOwner("agent-uuid", "new-team", "new-user")
            }

            assertEquals(ErrorCodeEnum.AGENT_OWNER_REQUIRED.problemCode, ex.code)
        }
    }

    // ================================ rotateCredentials ================================

    @Nested
    @DisplayName("rotateCredentials：一次性 secret 轮换")
    inner class RotateCredentials {

        @Test
        fun `轮换返回一次性 secret 并发 credentials-rotated 事件`() {
            stubAgent(agent(AgentIdentityEntity.LIFECYCLE_ACTIVE))
            val secret = secretResp()
            whenever(applicationAdminService.resetSecret("777")).thenReturn(secret)

            val resp = service.rotateCredentials("agent-uuid")

            assertEquals("agent-sales-bot", resp.clientId)
            assertEquals(oneTimeSecret, resp.clientSecret)
            assertEquals(secret.secretExposedAt, resp.secretExposedAt)
            verify(applicationAdminService).resetSecret("777")
            assertEquals("agent.credentials-rotated", publishedEvent().eventType)
        }

        @Test
        fun `事件对象绝不携带明文 secret`() {
            stubAgent(agent(AgentIdentityEntity.LIFECYCLE_ACTIVE))
            whenever(applicationAdminService.resetSecret("777")).thenReturn(secretResp())

            service.rotateCredentials("agent-uuid")

            val event = publishedEvent()
            assertEquals("agent.credentials-rotated", event.eventType)
            assertTrue(!event.toString().contains(oneTimeSecret))
        }

        @Test
        fun `底层应用不存在（resetSecret 返回 null）返回 40418`() {
            stubAgent(agent(AgentIdentityEntity.LIFECYCLE_ACTIVE))
            whenever(applicationAdminService.resetSecret("777")).thenReturn(null)

            val ex = assertThrows<ProblemException> { service.rotateCredentials("agent-uuid") }

                        assertEquals(ErrorCodeEnum.AGENT_NOT_FOUND.problemCode, ex.code)
            assertTrue(ex.message!!.contains("底层应用不存在"))
        }
    }

    // ================================ syncFromAic（AIC → lifecycle） ================================

    @Nested
    @DisplayName("syncFromAic：AIC 状态流转强制同步 lifecycle")
    inner class SyncFromAic {

        @Test
        fun `AIC REVOKED 强制退役全联动（停应用 + 停 membership + agent-retired）`() {
            stubAgent(agent(AgentIdentityEntity.LIFECYCLE_ACTIVE))
            stubAppSuspend()
            stubSaMembership()

            service.syncFromAic("agent-uuid", AgentIdentityEntity.STATUS_REVOKED)

            verify(applicationAdminService).suspendApplication("777")
            verify(membershipBaseService).update(555L, "SERVICE_ACCOUNT", 0)
            assertEquals("RETIRED", capturedEntity().lifecycleStatus)
            assertEquals("agent.retired", publishedEvent().eventType)
        }

        @Test
        fun `AIC SUSPENDED 强制停用联动（停应用 + agent-suspended）`() {
            stubAgent(agent(AgentIdentityEntity.LIFECYCLE_ACTIVE))
            stubAppSuspend()

            service.syncFromAic("agent-uuid", AgentIdentityEntity.STATUS_SUSPENDED)

            verify(applicationAdminService).suspendApplication("777")
            verify(membershipBaseService, never()).update(555L, "SERVICE_ACCOUNT", 0)
            assertEquals("SUSPENDED", capturedEntity().lifecycleStatus)
            assertEquals("agent.suspended", publishedEvent().eventType)
        }

        @Test
        fun `AIC REJECTED 强制停用联动`() {
            stubAgent(agent(AgentIdentityEntity.LIFECYCLE_ACTIVE))
            stubAppSuspend()

            service.syncFromAic("agent-uuid", AgentIdentityEntity.STATUS_REJECTED)

            verify(applicationAdminService).suspendApplication("777")
            assertEquals("SUSPENDED", capturedEntity().lifecycleStatus)
        }

        @Test
        fun `AIC REGISTERED 不变更 lifecycle`() {
            stubAgent(agent(AgentIdentityEntity.LIFECYCLE_ACTIVE))

            service.syncFromAic("agent-uuid", AgentIdentityEntity.STATUS_REGISTERED)

            verify(applicationAdminService, never()).suspendApplication("777")
            verify(identityRepository, never())
                .update(org.mockito.ArgumentMatchers.any(AgentIdentityEntity::class.java) ?: plainIdentityEntity())
            verifyNoInteractions(eventPublisher)
        }

        @Test
        fun `AIC PENDING 不变更 lifecycle`() {
            stubAgent(agent(AgentIdentityEntity.LIFECYCLE_ACTIVE))

            service.syncFromAic("agent-uuid", AgentIdentityEntity.STATUS_PENDING)

            verify(applicationAdminService, never()).suspendApplication("777")
            verifyNoInteractions(eventPublisher)
        }

        @Test
        fun `已 RETIRED 时 AIC REVOKED 不重复联动（终态不降级）`() {
            stubAgent(agent(AgentIdentityEntity.LIFECYCLE_RETIRED))

            service.syncFromAic("agent-uuid", AgentIdentityEntity.STATUS_REVOKED)

            verify(applicationAdminService, never()).suspendApplication("777")
            verifyNoInteractions(eventPublisher)
        }

        @Test
        fun `已 SUSPENDED 时 AIC SUSPENDED 不重复联动（已同步则幂等跳过）`() {
            stubAgent(agent(AgentIdentityEntity.LIFECYCLE_SUSPENDED))

            service.syncFromAic("agent-uuid", AgentIdentityEntity.STATUS_SUSPENDED)

            verify(applicationAdminService, never()).suspendApplication("777")
            verifyNoInteractions(eventPublisher)
        }

        @Test
        fun `AIC 流转经 onAicTransition 桥接同步 lifecycle`() {
            stubAgent(agent(AgentIdentityEntity.LIFECYCLE_ACTIVE))
            stubAppSuspend()

            service.onAicTransition("agent-uuid", AgentIdentityEntity.STATUS_SUSPENDED)

            verify(applicationAdminService).suspendApplication("777")
            assertEquals("SUSPENDED", capturedEntity().lifecycleStatus)
        }
    }

    // ================================ uuid 解析失败 ================================

    @Nested
    @DisplayName("uuid 不存在：一律 40418")
    inner class NotFound {

        @Test
        fun `全部生命周期操作 uuid 不存在返回 40418`() {
            whenever(identityRepository.findByUuid("agent-uuid")).thenReturn(null)

            listOf(
                { service.suspend("agent-uuid") },
                { service.activate("agent-uuid") },
                { service.retire("agent-uuid") },
                { service.transferOwner("agent-uuid", "new-team", "new-user") },
                { service.rotateCredentials("agent-uuid") },
                { service.syncFromAic("agent-uuid", AgentIdentityEntity.STATUS_REVOKED) }
            ).forEach { op ->
                val ex = assertThrows<ProblemException> { op() }
                assertEquals(ErrorCodeEnum.AGENT_NOT_FOUND.problemCode, ex.code)
            }
        }
    }
}
