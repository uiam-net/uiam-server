package net.uiam.core.event

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.Mockito.mock
import org.mockito.Mockito.times
import org.mockito.Mockito.verify
import net.uiam.core.domain.event.IdentityCreatedEvent
import net.uiam.core.domain.event.IdentityLinkedEvent
import net.uiam.core.domain.event.IdentityRecognizedEvent
import net.uiam.core.service.impl.WebhookServiceImpl
import java.time.OffsetDateTime

/**
 * [IdentityWebhookEventListener] 测试（task-8）：
 * weoa 公众号事件识别出的身份 → `identity.recognized` / `identity.created` / `identity.linked` webhook。
 * payload 契约：uuid-only（identity_uuid / tenant_code / space_uuid），零雪花 Long。
 */
class IdentityWebhookEventListenerTest {

    private val webhookService = mock(WebhookServiceImpl::class.java)
    private lateinit var listener: IdentityWebhookEventListener

    /** publishEvent 调用的全参捕获结果 */
    private data class Published(
        val eventType: String,
        val tenantId: Long,
        val spaceId: Long,
        val payload: Map<String, Any?>,
    )

    @BeforeEach
    fun setUp() {
        listener = IdentityWebhookEventListener(webhookService)
    }

    /** 全参 capture（Kotlin 非空参数下 eq()/any() 会触发 Intrinsics NPE，统一走 captor） */
    private fun capturePublish(times: Int): MutableList<Published> {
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
        return eventCaptor.allValues
            .mapIndexed { i, eventType ->
                Published(
                    eventType = eventType,
                    tenantId = tenantCaptor.allValues[i],
                    spaceId = spaceCaptor.allValues[i],
                    payload = payloadCaptor.allValues[i],
                )
            }
            .toMutableList()
    }

    private fun recognized() = IdentityRecognizedEvent(
        tenantId = 10L,
        spaceId = 5L,
        identityUuid = "id-uuid-1",
        tenantCode = "crm-1001",
        spaceUuid = "space-uuid-1",
        openid = "oX-1",
        unionid = null,
        connectorType = "weoa",
        weixinEvent = "subscribe",
    )

    @Test
    fun `identity recognized - webhook 事件名与 scope 正确传递`() {
        listener.onIdentityRecognized(recognized())

        val call = capturePublish(times = 1).single()
        assertEquals("identity.recognized", call.eventType)
        assertEquals(10L, call.tenantId, "tenantId 是服务端投递 scope（内部值），不进 payload")
        assertEquals(5L, call.spaceId)
    }

    @Test
    fun `payload 契约 - uuid-only 且字段齐全`() {
        listener.onIdentityRecognized(recognized())

        val payload = capturePublish(times = 1).single().payload
        assertEquals("id-uuid-1", payload["identity_uuid"])
        assertEquals("crm-1001", payload["tenant_code"])
        assertEquals("space-uuid-1", payload["space_uuid"])
        assertEquals("oX-1", payload["openid"])
        assertTrue(payload.containsKey("unionid") && payload["unionid"] == null, "unionid 可缺省但键存在")
        assertEquals("weoa", payload["connector_type"])
        assertEquals("subscribe", payload["event"])
        // occurred_at 为 ISO-8601
        assertNotNull(OffsetDateTime.parse(payload["occurred_at"] as String))
        // 零雪花：payload 值全部是 String 或 null，不带内部 Long id
        assertTrue(
            payload.values.all { it == null || it is String },
            "payload 必须是 uuid-only：${payload.values}"
        )
    }

    @Test
    fun `identity created - JIT 新建身份走 identity-created`() {
        listener.onIdentityCreated(
            IdentityCreatedEvent(
                tenantId = 10L, spaceId = 5L, identityUuid = "id-uuid-2",
                tenantCode = "crm-1001", spaceUuid = "space-uuid-1",
                openid = "oX-2", unionid = null, connectorType = "weoa", weixinEvent = "subscribe",
            )
        )

        val call = capturePublish(times = 1).single()
        assertEquals("identity.created", call.eventType)
        assertEquals("oX-2", call.payload["openid"])
    }

    @Test
    fun `identity linked - unionid 补录绑定走 identity-linked`() {
        listener.onIdentityLinked(
            IdentityLinkedEvent(
                tenantId = 10L, spaceId = 5L, identityUuid = "id-uuid-3",
                tenantCode = "crm-1001", spaceUuid = "space-uuid-1",
                openid = "oX-3", unionid = "union-9", connectorType = "weoa", weixinEvent = "subscribe",
            )
        )

        val call = capturePublish(times = 1).single()
        assertEquals("identity.linked", call.eventType)
        assertEquals("union-9", call.payload["unionid"])
    }
}
