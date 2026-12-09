package net.uiam.core.event

import tools.jackson.databind.ObjectMapper
import tools.jackson.databind.json.JsonMapper
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.Mockito.mock
import org.mockito.Mockito.times
import org.mockito.Mockito.verify
import net.uiam.core.domain.event.MembershipCreatedEvent
import net.uiam.core.domain.event.MembershipUpdatedEvent
import net.uiam.core.service.impl.WebhookServiceImpl

/**
 * [WebhookEventListener] 事件类型映射测试（integration-scenarios 096）：
 * 状态翻转时在 `user.updated` 之外附加语义化的 `user.disabled` / `user.activated`，
 * 业务方无需自行解析 changes.status。
 */
class WebhookEventListenerTest {

    private val webhookService = mock(WebhookServiceImpl::class.java)
    private lateinit var listener: WebhookEventListener

    @BeforeEach
    fun setUp() {
        // ObjectMapper 真实实例：同时验证 data class → Map 转换可用
        listener = WebhookEventListener(webhookService, JsonMapper.builder().findAndAddModules().build())
    }

    /** 全参 capture（Kotlin 非空参数下 eq()/any() 会触发 Intrinsics NPE，统一走 captor） */
    private fun verifyPublish(times: Int = 1): List<Pair<String, Map<String, Any?>>> {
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
        return eventCaptor.allValues.zip(payloadCaptor.allValues)
    }

    private fun updatedEvent(changes: Map<String, Any?>): MembershipUpdatedEvent =
        MembershipUpdatedEvent(
            membershipId = 10L,
            membershipUuid = "m-10",
            tenantId = 1L,
            spaceId = 100L,
            tenantCode = "crm-1001",
            username = "alice",
            changes = changes
        )

    @Test
    fun `membership disable publishes user-updated plus user-disabled`() {
        listener.onMembershipUpdated(updatedEvent(mapOf("status" to mapOf("from" to 1, "to" to 0))))

        val published = verifyPublish(times = 2)
        assertEquals(setOf("user.updated", "user.disabled"), published.map { it.first }.toSet())
        val disabled = published.first { it.first == "user.disabled" }.second
        assertEquals("alice", disabled["username"], "payload 自带租户内用户名，消费方可直接定位主体")
        assertEquals("m-10", disabled["membershipUuid"])
        assertEquals("user.disabled", disabled["event"])
        val data = disabled["data"] as? Map<*, *>
        assertTrue(data != null, "user.disabled 应同时携带标准 data 信封供外部接收器（如 lexcorp-copilot）消费")
        assertEquals("m-10", data?.get("user_id"))
        assertEquals("m-10", data?.get("membership_uuid"))
        assertEquals("alice", data?.get("username"))
        assertEquals("crm-1001", data?.get("tenant_code"))
    }

    @Test
    fun `membership activate publishes user-updated plus user-activated`() {
        listener.onMembershipUpdated(updatedEvent(mapOf("status" to mapOf("from" to 0, "to" to 1))))

        val published = verifyPublish(times = 2)
        assertEquals(setOf("user.updated", "user.activated"), published.map { it.first }.toSet())
    }

    @Test
    fun `non-status update publishes only user-updated`() {
        listener.onMembershipUpdated(updatedEvent(mapOf("memberType" to mapOf("from" to "STANDARD", "to" to "ADMIN"))))

        val published = verifyPublish(times = 1)
        assertEquals("user.updated", published.single().first)
    }

    @Test
    fun `membership created publishes user-created`() {
        listener.onMembershipCreated(
            MembershipCreatedEvent(
                membershipId = 11L, membershipUuid = "m-11", tenantId = 1L, spaceId = 100L,
                tenantCode = "crm-1001", identityId = 5L, username = "bob",
                memberType = "STANDARD", source = "console"
            )
        )

        val published = verifyPublish(times = 1)
        assertEquals("user.created", published.single().first)
        assertTrue(published.single().second.isNotEmpty(), "payload 携带事件完整字段")
    }
}
