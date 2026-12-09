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
import org.mockito.Mockito.times
import org.mockito.Mockito.verify
import net.uiam.agent.domain.event.AgentLifecycleEvent
import net.uiam.agent.repository.AgentIdentityRepository
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.service.impl.WebhookServiceImpl

/**
 * [AgentWebhookEventListener] 单元测试（P6 Task 9：`agent.*` webhook 事件族；
 * Task 10 的 owner 离职 hook 见 AgentOrphanHookTest）。
 *
 * WebhookServiceImpl 用 Mockito mock；ObjectMapper 用真实实例，
 * 同时验证 data class → payload Map 转换可用（照 core WebhookEventListenerTest 同款裁定）。
 *
 * @author UIAM Team
 * @since 2026-09-06
 */
@DisplayName("AgentWebhookEventListener - agent.* 事件转 webhook 推送")
class AgentWebhookEventListenerTest {

    private val webhookService = mock(WebhookServiceImpl::class.java)
    private lateinit var listener: AgentWebhookEventListener

    @BeforeEach
    fun setUp() {
        // ObjectMapper 真实实例（含 JavaTimeModule：occurredAt 为 OffsetDateTime）
        listener = AgentWebhookEventListener(
            webhookService,
            JsonMapper.builder().findAndAddModules().build(),
            mock(MembershipRepository::class.java),
            mock(AgentIdentityRepository::class.java),
            issuerUrl = "https://iam.example.com/"
        )
    }

    private fun lifecycleEvent(eventType: String = "agent.created") = AgentLifecycleEvent(
        eventType = eventType,
        agentId = "agent-uuid-1",
        agentCode = "sales-bot",
        tenantId = 1L,
        tenantCode = "tenant-one",
        spaceId = 100L,
        ownerTeamUuid = "team-uuid",
        ownerUserUuid = "user-uuid"
    )

    /** publishEvent 全参捕获结果（Kotlin 非空参数下 eq()/any() 会触发 Intrinsics NPE，统一走 captor） */
    private data class PublishedCall(
        val eventType: String,
        val tenantId: Long,
        val spaceId: Long,
        val payload: Map<String, Any?>
    )

    private fun verifyPublish(times: Int = 1): List<PublishedCall> {
        val eventCaptor = ArgumentCaptor.forClass(String::class.java)
        val tenantCaptor = ArgumentCaptor.forClass(Long::class.java)
        val spaceCaptor = ArgumentCaptor.forClass(Long::class.java)
        @Suppress("UNCHECKED_CAST")
        val payloadCaptor = ArgumentCaptor.forClass(Map::class.java) as ArgumentCaptor<Map<String, Any?>>
        verify(webhookService, times(times)).publishEvent(
            eventCaptor.capture() ?: "",
            tenantCaptor.capture() ?: 0L,
            spaceCaptor.capture() ?: 0L,
            payloadCaptor.capture() ?: emptyMap()
        )
        return eventCaptor.allValues.mapIndexed { i, eventType ->
            PublishedCall(eventType, tenantCaptor.allValues[i], spaceCaptor.allValues[i], payloadCaptor.allValues[i])
        }
    }

    @Test
    fun `事件转换为 payload Map 并以事件自带 scope 推送`() {
        listener.onAgentLifecycle(lifecycleEvent("agent.created"))

        val published = verifyPublish(times = 1)
        val call = published.single()
        assertEquals("agent.created", call.eventType)
        // scope 取自事件自带字段（AFTER_COMMIT 消费线程无 ThreadLocal 可依赖）
        assertEquals(1L, call.tenantId)
        assertEquals("agent.created", call.payload["event"])
        val data = call.payload["data"] as? Map<*, *>
        assertTrue(data != null, "agent.* webhook 应同时携带标准 data 信封")
        assertEquals("agent-uuid-1", data?.get("agent_id"))
        assertEquals("sales-bot", data?.get("agent_code"))
        assertEquals("tenant-one", data?.get("tenant_code"))
        assertEquals(100L, call.spaceId)
        // payload 携带 agentId / agentCode，订阅方可直接定位主体
        assertEquals("agent-uuid-1", call.payload["agentId"])
        assertEquals("sales-bot", call.payload["agentCode"])
        assertEquals("tenant-one", call.payload["tenantCode"])
        // 一次性 secret 红线：payload 不含 secret 类字段
        assertTrue(call.payload.keys.none { it.lowercase().contains("secret") })
    }

    @Test
    fun `事件类型原样透传给 webhook 推送`() {
        for (eventType in listOf(
            "agent.activated", "agent.suspended", "agent.retired",
            "agent.owner-transferred", "agent.credentials-rotated",
            "agent.aic-registered", "agent.aic-revoked"
        )) {
            Mockito.clearInvocations(webhookService)
            listener.onAgentLifecycle(lifecycleEvent(eventType))

            val published = verifyPublish(times = 1)
            assertEquals(eventType, published.single().eventType)
        }
    }

    @Test
    fun `推送失败不向调用方传播`() {
        Mockito.doThrow(RuntimeException("webhook down"))
            .`when`(webhookService)
            .publishEvent(
                Mockito.anyString(),
                Mockito.anyLong(),
                Mockito.anyLong(),
                // matcher 以 elvis 占位值兜底（同 AgentLifecycleTest 裁定；K2 对
                // Map<String, Any?> 形参位置插非空检查，elvis 侧须显式类型参数）
                Mockito.any<Map<String, Any?>>() ?: emptyMap()
            )

        listener.onAgentLifecycle(lifecycleEvent())

        // 确认推送确实被尝试过（异常发生在 publishEvent 内而非转换阶段，测试不空转）
        assertEquals(1, verifyPublish(times = 1).size)
    }

    @Test
    fun `转换失败不向调用方传播且不触发推送`() {
        // Jackson 3 内建 java.time，裸 mapper 不再抛转换异常——改用 mock mapper 直接抛
        val brokenMapper = Mockito.mock(tools.jackson.databind.ObjectMapper::class.java)
        Mockito.`when`(
            brokenMapper.convertValue(
                Mockito.any<Object>(),
                Mockito.any(tools.jackson.core.type.TypeReference::class.java)
            )
        ).thenThrow(RuntimeException("转换失败"))
        val brokenListener = AgentWebhookEventListener(
            webhookService,
            brokenMapper,
            mock(MembershipRepository::class.java),
            mock(AgentIdentityRepository::class.java)
        )

        brokenListener.onAgentLifecycle(lifecycleEvent())

        Mockito.verifyNoInteractions(webhookService)
    }

    @Test
    fun `agent suspended 事件附带使用配置 issuerUrl 的 CAEP 载荷`() {
        listener.onAgentLifecycle(lifecycleEvent("agent.suspended"))

        val published = verifyPublish(times = 1).single()
        val caep = published.payload["caep"] as? Map<*, *>
        assertTrue(caep != null, "agent.suspended 应携带 caep 标准载荷")
        assertEquals("https://iam.example.com", caep?.get("iss"))
    }
}
