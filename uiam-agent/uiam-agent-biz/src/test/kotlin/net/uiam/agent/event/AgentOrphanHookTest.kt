package net.uiam.agent.event

import tools.jackson.databind.json.JsonMapper
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.DisplayName
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.Mockito
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.times
import org.mockito.Mockito.verify
import org.mockito.Mockito.verifyNoInteractions
import org.mockito.Mockito.`when` as whenever
import net.uiam.agent.domain.entity.AgentIdentityEntity
import net.uiam.agent.repository.AgentIdentityRepository
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.event.MembershipUpdatedEvent
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.service.impl.WebhookServiceImpl

/**
 * [AgentWebhookEventListener.onMembershipDisabled] 单元测试（P6 Task 10：owner 离职 → ORPHANED hook）。
 *
 * 矩阵（brief 为权威）：
 * - 禁用事件 + SA membership + applicationId + ACTIVE 登记行 → ORPHANED 持久化 +
 *   `agent.orphaned` webhook 发布；无任何 token 撤销 / application 变更入口
 *   （hook 只依赖 membership/agent 两个仓储，application 治理服务根本不在依赖图内）
 * - 快速过滤：changes 无 status 或 status.to != 0 → 连回查都不发生
 * - 非 SA membership → 无动作
 * - 权威回查 status 非 0 → 无动作（changes 形状不作契约，以库内状态为准）
 * - SA 但 applicationId 为空 → 无动作
 * - 登记行已 RETIRED / 已 SUSPENDED → 不覆盖（仅 ACTIVE → ORPHANED）
 * - membership 无法解析 → 告警 + 无动作
 *
 * 协作对象全部用原生 Mockito mock（同 AgentLifecycleTest：不引 mockito-kotlin，
 * matcher 以 elvis 占位值兜底 Kotlin 非空参数）。
 *
 * @author UIAM Team
 * @since 2026-09-06
 */
@DisplayName("AgentOrphanHook - owner 离职（membership 禁用）→ ACTIVE 登记 ORPHANED")
class AgentOrphanHookTest {

    private val webhookService = mock(WebhookServiceImpl::class.java)
    private val membershipRepository = mock(MembershipRepository::class.java)
    private val agentIdentityRepository = mock(AgentIdentityRepository::class.java)
    private lateinit var listener: AgentWebhookEventListener

    @BeforeEach
    fun setUp() {
        listener = AgentWebhookEventListener(
            webhookService,
            JsonMapper.builder().findAndAddModules().build(),
            membershipRepository,
            agentIdentityRepository
        )
    }

    // ================================ 测试夹具 ================================

    /** IdentityBaseServiceImpl.disableWithMemberships 离职路径发布的事件形状 */
    private fun disableEvent(changes: Map<String, Any?> = mapOf("status" to mapOf("from" to 1, "to" to 0))) =
        MembershipUpdatedEvent(
            membershipId = 555L,
            membershipUuid = "membership-uuid",
            tenantId = 1L,
            spaceId = 100L,
            tenantCode = "tenant-one",
            username = "sales-bot-sa",
            changes = changes
        )

    private fun membership(
        memberType: String = MembershipEntity.MEMBER_TYPE_SERVICE_ACCOUNT,
        status: Int? = MembershipEntity.STATUS_DISABLED,
        applicationId: Long? = 777L
    ) = MembershipEntity(
        id = 555L,
        uuid = "membership-uuid",
        tenantId = 1L,
        spaceId = 100L,
        username = "sales-bot-sa",
        memberType = memberType,
        status = status,
        applicationId = applicationId
    )

    private fun agent(lifecycleStatus: String = AgentIdentityEntity.LIFECYCLE_ACTIVE) = AgentIdentityEntity(
        id = 99L,
        uuid = "agent-uuid",
        tenantId = 1L,
        applicationId = 777L,
        aic = "1.2.156.3088.1.1.34C2.478BDF.3GF546.0JU4",
        aicStatus = AgentIdentityEntity.STATUS_REGISTERED,
        lifecycleStatus = lifecycleStatus,
        ownerTeamId = 5L,
        ownerUserId = 6L,
        agentCode = "sales-bot"
    )

    private fun stubResolvableAgent(lifecycleStatus: String = AgentIdentityEntity.LIFECYCLE_ACTIVE) {
        whenever(membershipRepository.findMembershipByIdUnscoped(555L)).thenReturn(membership())
        whenever(agentIdentityRepository.findByApplicationId(777L)).thenReturn(agent(lifecycleStatus))
        whenever(agentIdentityRepository.ownerTeamUuidById(5L)).thenReturn("team-uuid")
        whenever(agentIdentityRepository.ownerUserUuidById(6L)).thenReturn("user-uuid")
    }

    /** publishEvent 全参捕获（Kotlin 非空参数下 any() 会触发 Intrinsics NPE，统一走 captor，同 AgentWebhookEventListenerTest） */
    private fun capturedPublish(): Triple<String, Long, Map<String, Any?>> {
        val eventCaptor = ArgumentCaptor.forClass(String::class.java)
        val tenantCaptor = ArgumentCaptor.forClass(Long::class.java)
        val spaceCaptor = ArgumentCaptor.forClass(Long::class.java)
        @Suppress("UNCHECKED_CAST")
        val payloadCaptor = ArgumentCaptor.forClass(Map::class.java) as ArgumentCaptor<Map<String, Any?>>
        verify(webhookService, times(1)).publishEvent(
            eventCaptor.capture() ?: "",
            tenantCaptor.capture() ?: 0L,
            spaceCaptor.capture() ?: 0L,
            payloadCaptor.capture() ?: emptyMap()
        )
        return Triple(eventCaptor.value, tenantCaptor.value, payloadCaptor.value)
    }

    // ================================ 正向路径 ================================

    @Test
    fun `禁用事件+SA+applicationId+ACTIVE 行 → ORPHANED 持久化并发布 agent-orphaned`() {
        stubResolvableAgent()

        listener.onMembershipDisabled(disableEvent())

        // 仅登记行治理列被更新
        val updateCaptor = ArgumentCaptor.forClass(AgentIdentityEntity::class.java)
        verify(agentIdentityRepository, times(1)).update(updateCaptor.capture() ?: agent())
        val updated = updateCaptor.value
        assertEquals(AgentIdentityEntity.LIFECYCLE_ORPHANED, updated.lifecycleStatus)
        // E.4：只冻结新签发——不撤存量 token、不动 application（登记行其余字段原样保留）
        assertEquals(99L, updated.id)
        assertEquals(777L, updated.applicationId)
        assertEquals(AgentIdentityEntity.STATUS_REGISTERED, updated.aicStatus)

        // agent.orphaned 事件以事件自带 scope 推送，payload 与其他 agent.* 事件同构
        val (eventType, tenantId, payload) = capturedPublish()
        assertEquals("agent.orphaned", eventType)
        assertEquals(1L, tenantId)
        assertEquals("agent-uuid", payload["agentId"])
        assertEquals("sales-bot", payload["agentCode"])
        assertEquals("tenant-one", payload["tenantCode"])
        assertEquals("team-uuid", payload["ownerTeamUuid"])
        assertEquals("user-uuid", payload["ownerUserUuid"])
    }

    // ================================ 守卫路径 ================================

    @Test
    fun `changes 无 status 字段 → 快速过滤，连回查都不发生`() {
        listener.onMembershipDisabled(
            disableEvent(changes = mapOf("memberType" to mapOf("from" to "STANDARD", "to" to "ADMIN")))
        )

        verifyNoInteractions(membershipRepository, agentIdentityRepository, webhookService)
    }

    @Test
    fun `changes status-to 非 0（激活类变更）→ 快速过滤，连回查都不发生`() {
        listener.onMembershipDisabled(
            disableEvent(changes = mapOf("status" to mapOf("from" to 0, "to" to 1)))
        )

        verifyNoInteractions(membershipRepository, agentIdentityRepository, webhookService)
    }

    @Test
    fun `membership 回查不存在 → 告警无动作`() {
        whenever(membershipRepository.findMembershipByIdUnscoped(555L)).thenReturn(null)

        listener.onMembershipDisabled(disableEvent())

        verify(membershipRepository, times(1)).findMembershipByIdUnscoped(555L)
        verifyNoInteractions(agentIdentityRepository, webhookService)
    }

    @Test
    fun `非 SA membership → 无动作`() {
        whenever(membershipRepository.findMembershipByIdUnscoped(555L))
            .thenReturn(membership(memberType = MembershipEntity.MEMBER_TYPE_STANDARD))

        listener.onMembershipDisabled(disableEvent())

        verifyNoInteractions(agentIdentityRepository, webhookService)
    }

    @Test
    fun `回查 status 非 0（权威状态非禁用）→ 无动作`() {
        whenever(membershipRepository.findMembershipByIdUnscoped(555L))
            .thenReturn(membership(status = MembershipEntity.STATUS_ACTIVE))

        listener.onMembershipDisabled(disableEvent())

        verifyNoInteractions(agentIdentityRepository, webhookService)
    }

    @Test
    fun `SA 但 applicationId 为空 → 无动作`() {
        whenever(membershipRepository.findMembershipByIdUnscoped(555L))
            .thenReturn(membership(applicationId = null))

        listener.onMembershipDisabled(disableEvent())

        verifyNoInteractions(agentIdentityRepository, webhookService)
    }

    @Test
    fun `登记行不存在 → 无动作`() {
        whenever(membershipRepository.findMembershipByIdUnscoped(555L)).thenReturn(membership())
        whenever(agentIdentityRepository.findByApplicationId(777L)).thenReturn(null)

        listener.onMembershipDisabled(disableEvent())

        verify(agentIdentityRepository, never()).update(Mockito.any(AgentIdentityEntity::class.java) ?: agent())
        verifyNoInteractions(webhookService)
    }

    @Test
    fun `登记行已 RETIRED → 不覆盖不发布`() {
        stubResolvableAgent(lifecycleStatus = AgentIdentityEntity.LIFECYCLE_RETIRED)

        listener.onMembershipDisabled(disableEvent())

        verify(agentIdentityRepository, never()).update(Mockito.any(AgentIdentityEntity::class.java) ?: agent())
        verifyNoInteractions(webhookService)
    }

    @Test
    fun `登记行已 SUSPENDED → 不覆盖不发布`() {
        stubResolvableAgent(lifecycleStatus = AgentIdentityEntity.LIFECYCLE_SUSPENDED)

        listener.onMembershipDisabled(disableEvent())

        verify(agentIdentityRepository, never()).update(Mockito.any(AgentIdentityEntity::class.java) ?: agent())
        verifyNoInteractions(webhookService)
    }

    @Test
    fun `ORPHANED 行重复禁用事件 → 幂等无动作`() {
        stubResolvableAgent(lifecycleStatus = AgentIdentityEntity.LIFECYCLE_ORPHANED)

        listener.onMembershipDisabled(disableEvent())

        verify(agentIdentityRepository, never()).update(Mockito.any(AgentIdentityEntity::class.java) ?: agent())
        verifyNoInteractions(webhookService)
    }

    @Test
    fun `回查抛异常 → 不传播（事务已提交，hook 不得影响主流程）`() {
        whenever(membershipRepository.findMembershipByIdUnscoped(555L))
            .thenThrow(RuntimeException("db down"))

        listener.onMembershipDisabled(disableEvent())

        verifyNoInteractions(agentIdentityRepository, webhookService)
    }

    @Test
    fun `发布失败不向调用方传播且登记行已持久化`() {
        stubResolvableAgent()
        Mockito.doThrow(RuntimeException("webhook down"))
            .`when`(webhookService)
            .publishEvent(
                Mockito.anyString(),
                Mockito.anyLong(),
                Mockito.anyLong(),
                Mockito.any<Map<String, Any?>>() ?: emptyMap()
            )

        listener.onMembershipDisabled(disableEvent())

        verify(agentIdentityRepository, times(1)).update(Mockito.any(AgentIdentityEntity::class.java) ?: agent())
        assertTrue(true)
    }
}
