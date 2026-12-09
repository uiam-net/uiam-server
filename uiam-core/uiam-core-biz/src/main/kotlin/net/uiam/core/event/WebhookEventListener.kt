package net.uiam.core.event

import tools.jackson.core.type.TypeReference
import tools.jackson.databind.ObjectMapper
import org.slf4j.LoggerFactory
import org.springframework.beans.factory.annotation.Qualifier
import org.springframework.stereotype.Component
import org.springframework.transaction.event.TransactionPhase
import org.springframework.transaction.event.TransactionalEventListener
import net.uiam.core.domain.event.MembershipCreatedEvent
import net.uiam.core.domain.event.MembershipUpdatedEvent
import net.uiam.core.domain.event.TenantStatusChangedEvent
import net.uiam.core.service.impl.WebhookServiceImpl

/**
 * Webhook 事件监听器（core 域）
 *
 * 监听 core 域业务事件，转换为 webhook 事件推送：
 * - [MembershipCreatedEvent] → `user.created`
 * - [MembershipUpdatedEvent] → `user.updated`；状态翻转时附加 `user.disabled` / `user.activated`
 * - [TenantStatusChangedEvent] → `tenant.suspended` / `tenant.activated`
 *
 * 全部在 `@TransactionalEventListener(AFTER_COMMIT)` 阶段消费，确保只有业务事务提交成功后
 * 才推送 webhook，避免因业务回滚产生幽灵事件。同时，由于消费发生在不同线程，
 * 事件对象自带 scope（tenantId / spaceId），不依赖 `RequestContext` ThreadLocal。
 *
 * @author UIAM Team
 */
@Component
class WebhookEventListener(
    private val webhookService: WebhookServiceImpl,
    @Qualifier("internalJsonMapper")
    private val objectMapper: ObjectMapper
) {

    private val logger = LoggerFactory.getLogger(WebhookEventListener::class.java)
    private val mapTypeRef = object : TypeReference<Map<String, Any?>>() {}

    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
    fun onMembershipCreated(event: MembershipCreatedEvent) {
        publishMembershipEvent(
            eventType = "user.created",
            tenantId = event.tenantId,
            spaceId = event.spaceId,
            payload = event,
            membershipUuid = event.membershipUuid,
            username = event.username,
            tenantCode = event.tenantCode
        )
    }

    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
    fun onMembershipUpdated(event: MembershipUpdatedEvent) {
        publishMembershipEvent(
            eventType = "user.updated",
            tenantId = event.tenantId,
            spaceId = event.spaceId,
            payload = event,
            membershipUuid = event.membershipUuid,
            username = event.username,
            tenantCode = event.tenantCode,
            changes = event.changes
        )
        // 096：状态变更额外推送语义化事件，业务方无需自行解析 changes.status
        val statusChange = event.changes["status"] as? Map<*, *>
        val toStatus = statusChange?.get("to") as? Int
        if (toStatus != null) {
            val eventType = if (toStatus == 1) "user.activated" else "user.disabled"
            publishMembershipEvent(
                eventType = eventType,
                tenantId = event.tenantId,
                spaceId = event.spaceId,
                payload = event,
                membershipUuid = event.membershipUuid,
                username = event.username,
                tenantCode = event.tenantCode,
                changes = event.changes
            )
        }
    }

    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
    fun onTenantStatusChanged(event: TenantStatusChangedEvent) {
        val eventType = if (event.toStatus == 0) "tenant.suspended" else "tenant.activated"
        publish(eventType, event.tenantId, 0L, event)
    }

    /**
     * 成员类事件同时保留既有顶层字段（向后兼容旧消费方）与标准信封
     * `{event, data: {user_id, membership_uuid, username, tenant_code, ...}}`
     * （其中 `data.user_id` 为 membership UUID，与对外 UUID-only 契约及 外部编排器 接收器对齐）。
     */
    private fun publishMembershipEvent(
        eventType: String,
        tenantId: Long,
        spaceId: Long,
        payload: Any,
        membershipUuid: String,
        username: String,
        tenantCode: String?,
        changes: Map<String, Any?>? = null
    ) {
        try {
            val payloadMap = LinkedHashMap<String, Any?>(objectMapper.convertValue(payload, mapTypeRef))
            val data = LinkedHashMap<String, Any?>()
            data["user_id"] = membershipUuid
            data["membership_uuid"] = membershipUuid
            data["username"] = username
            if (tenantCode != null) {
                data["tenant_code"] = tenantCode
            }
            if (changes != null) {
                data["changes"] = changes
            }
            payloadMap["event"] = eventType
            payloadMap["data"] = data
            webhookService.publishEvent(eventType, tenantId, spaceId, payloadMap)
        } catch (e: Exception) {
            logger.warn("Webhook 事件转换或推送失败 eventType={} err={}", eventType, e.message)
        }
    }

    private fun publish(eventType: String, tenantId: Long, spaceId: Long, payload: Any) {
        try {
            val payloadMap: Map<String, Any?> = objectMapper.convertValue(payload, mapTypeRef)
            webhookService.publishEvent(eventType, tenantId, spaceId, payloadMap)
        } catch (e: Exception) {
            logger.warn("Webhook 事件转换或推送失败 eventType={} err={}", eventType, e.message)
        }
    }
}
