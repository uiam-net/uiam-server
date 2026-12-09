package net.uiam.core.event

import org.slf4j.LoggerFactory
import org.springframework.stereotype.Component
import org.springframework.transaction.event.TransactionPhase
import org.springframework.transaction.event.TransactionalEventListener
import net.uiam.core.domain.event.IdentityCreatedEvent
import net.uiam.core.domain.event.IdentityLinkedEvent
import net.uiam.core.domain.event.IdentityRecognizedEvent
import net.uiam.core.domain.event.IdentityWebhookPayload
import net.uiam.core.service.impl.WebhookServiceImpl

/**
 * 身份 webhook 事件监听器（task-8：weoa 公众号事件 → `identity.*` webhook）
 *
 * 监听 connector 模块（公众号事件通道）发布的身份 ApplicationEvent，转换为 webhook 推送：
 * - [IdentityRecognizedEvent] → `identity.recognized`（openid 精确命中既有身份）
 * - [IdentityCreatedEvent] → `identity.created`（JIT 新建身份）
 * - [IdentityLinkedEvent] → `identity.linked`（unionid 命中补录绑定）
 *
 * 供资源方做“客户识别落库”：关注/取关/发消息 → 识别客户 → 落库/更新客户档案。
 *
 * 全部在 `@TransactionalEventListener(AFTER_COMMIT)` 阶段消费，确保只有身份解析/开户
 * 事务提交成功后才推送 webhook，避免因业务回滚产生幽灵事件。事件对象自带 scope
 * （tenantId / spaceId），不依赖 `RequestContext` ThreadLocal（发布方为无登录态的
 * 微信回调线程）。payload 为 uuid-only（零雪花），组装逻辑见 [IdentityWebhookPayload]。
 *
 * @author UIAM Team
 */
@Component
class IdentityWebhookEventListener(
    private val webhookService: WebhookServiceImpl
) {

    private val logger = LoggerFactory.getLogger(IdentityWebhookEventListener::class.java)

    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
    fun onIdentityRecognized(event: IdentityRecognizedEvent) {
        publish("identity.recognized", event)
    }

    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
    fun onIdentityCreated(event: IdentityCreatedEvent) {
        publish("identity.created", event)
    }

    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
    fun onIdentityLinked(event: IdentityLinkedEvent) {
        publish("identity.linked", event)
    }

    private fun publish(eventType: String, event: IdentityWebhookPayload) {
        try {
            webhookService.publishEvent(eventType, event.tenantId, event.spaceId, event.toWebhookPayload())
        } catch (e: Exception) {
            logger.warn("identity webhook 推送失败 eventType={} identityUuid={} err={}",
                eventType, event.identityUuid, e.message)
        }
    }
}
