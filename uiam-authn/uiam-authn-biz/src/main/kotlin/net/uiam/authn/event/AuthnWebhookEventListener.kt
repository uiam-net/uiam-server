package net.uiam.authn.event

import tools.jackson.core.type.TypeReference
import tools.jackson.databind.ObjectMapper
import org.slf4j.LoggerFactory
import org.springframework.beans.factory.annotation.Qualifier
import org.springframework.stereotype.Component
import org.springframework.transaction.event.TransactionPhase
import org.springframework.transaction.event.TransactionalEventListener
import net.uiam.core.service.impl.WebhookServiceImpl

/**
 * Webhook 事件监听器（authn 域，integration-scenarios 096）
 *
 * authn 域生命周期事件 → webhook 推送：
 * - [ApplicationStatusChangedEvent] → `application.suspended` / `application.activated`
 * - [ApplicationSecretRotatedEvent] → `application.secret_rotated`
 * - [TokenRevokedEvent] → `token.revoked`（018/024/036 撤销动作的资源侧联动信号）
 *
 * AFTER_COMMIT 消费：业务回滚不产生幽灵事件；事件自带 scope，不依赖 ThreadLocal。
 * payload 只发标识（uuid/clientId/计数），token/secret 原文绝不外发。
 * 三类事件均为租户级 scope（spaceId=0）。
 *
 * @author UIAM Team
 */
@Component
class AuthnWebhookEventListener(
    private val webhookService: WebhookServiceImpl,
    @Qualifier("internalJsonMapper")
    private val objectMapper: ObjectMapper
) {

    private val logger = LoggerFactory.getLogger(AuthnWebhookEventListener::class.java)
    private val mapTypeRef = object : TypeReference<Map<String, Any?>>() {}

    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
    fun onApplicationStatusChanged(event: ApplicationStatusChangedEvent) {
        val eventType = if (event.toStatus == 0) "application.suspended" else "application.activated"
        publish(eventType, event.tenantId, event)
    }

    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
    fun onApplicationSecretRotated(event: ApplicationSecretRotatedEvent) {
        publish("application.secret_rotated", event.tenantId, event)
    }

    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
    fun onTokenRevoked(event: TokenRevokedEvent) {
        publish("token.revoked", event.tenantId, event)
    }

    private fun publish(eventType: String, tenantId: Long, payload: Any) {
        try {
            val payloadMap: Map<String, Any?> = objectMapper.convertValue(payload, mapTypeRef)
            webhookService.publishEvent(eventType, tenantId, 0L, payloadMap)
        } catch (e: Exception) {
            logger.warn("Webhook 事件转换或推送失败 eventType={} err={}", eventType, e.message)
        }
    }
}
