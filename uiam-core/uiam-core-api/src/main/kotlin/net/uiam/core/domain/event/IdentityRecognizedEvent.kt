package net.uiam.core.domain.event

import java.time.OffsetDateTime

/**
 * 身份识别事件（既有身份命中）
 *
 * weoa 公众号事件接入（task-8）：事件推送携带的 openid 在 `connector_social_bindings`
 * 中精确命中既有绑定（身份已存在，无写入），Webhook 监听器据此推送 `identity.recognized`。
 * 供资源方做“客户识别落库”（粉丝关注/发消息 → 关联到既有客户）。
 *
 * 注意：该事件需要被 `@TransactionalEventListener(AFTER_COMMIT)` 异步消费，
 * 因此**所有上下文字段必须在事件对象里自带**，不能依赖 `RequestContext` 的 ThreadLocal。
 *
 * @property tenantId 所属租户 id（webhook 投递 scope，服务端内部值）
 * @property spaceId 所属空间 id（webhook 投递 scope，服务端内部值）
 * @property identityUuid 身份 uuid
 * @property tenantCode 租户 code（便于订阅方识别）
 * @property spaceUuid 空间 uuid
 * @property openid 连接器侧用户标识
 * @property unionid 联合 id（微信事件推送通常不携带，可为 null）
 * @property connectorType 连接器类型（weoa）
 * @property weixinEvent echo 微信事件名（subscribe / unsubscribe / text）
 *
 * @author UIAM Team
 */
data class IdentityRecognizedEvent(
    override val tenantId: Long,
    override val spaceId: Long,
    override val identityUuid: String,
    override val tenantCode: String?,
    override val spaceUuid: String?,
    override val openid: String,
    override val unionid: String?,
    override val connectorType: String,
    override val weixinEvent: String,
    override val occurredAt: OffsetDateTime = OffsetDateTime.now(),
) : IdentityWebhookPayload
