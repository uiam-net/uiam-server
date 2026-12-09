package net.uiam.audit.event

import org.slf4j.LoggerFactory
import org.springframework.beans.factory.annotation.Qualifier
import org.springframework.stereotype.Component
import org.springframework.transaction.event.TransactionPhase
import org.springframework.transaction.event.TransactionalEventListener
import net.uiam.audit.domain.event.SecurityAlertEvent
import net.uiam.core.service.impl.WebhookServiceImpl
import tools.jackson.databind.ObjectMapper

/**
 * Webhook 事件监听器（audit 域）
 *
 * 监听 audit 域的 [SecurityAlertEvent]，转换为 webhook `security.alert` 推送。
 *
 * 单独建一个 listener 而不是放进 `WebhookEventListener`：因为 `SecurityAlertEvent`
 * 属于 `uiam-audit-api`，audit 域的事件由 audit 模块自己消费更清晰（core 域的 listener
 * 不依赖 audit 模块）。
 *
 * 同样在 `@TransactionalEventListener(AFTER_COMMIT)` 阶段消费，保证告警写入成功后才推送。
 *
 * @author UIAM Team
 */
@Component
class AuditWebhookEventListener(
    private val webhookService: WebhookServiceImpl,
    @Qualifier("internalJsonMapper")
    private val objectMapper: ObjectMapper
) {

    private val logger = LoggerFactory.getLogger(AuditWebhookEventListener::class.java)

    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
    fun onSecurityAlert(event: SecurityAlertEvent) {
        try {
            val payloadMap: Map<String, Any?> = objectMapper.convertValue(event, Map::class.java)
                as Map<String, Any?>
            // tenantId 兜底为 0（平台级 scope），spaceId 直接透传
            webhookService.publishEvent("security.alert", event.tenantId ?: 0L, event.spaceId, payloadMap)
        } catch (e: Exception) {
            logger.warn("Webhook 事件转换或推送失败 eventType=security.alert err={}", e.message)
        }
    }
}
