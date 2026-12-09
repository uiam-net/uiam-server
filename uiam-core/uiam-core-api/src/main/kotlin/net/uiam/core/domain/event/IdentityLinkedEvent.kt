package net.uiam.core.domain.event

import java.time.OffsetDateTime

/**
 * 身份补录绑定事件（unionid 合并）
 *
 * weoa 公众号事件接入（task-8）：事件推送携带 unionid 且在登录租户内唯一命中既有
 * 身份时，向该身份补录新 (connector_type, openid) 绑定（同一人多应用合并），
 * Webhook 监听器据此推送 `identity.linked`。
 *
 * 现实约束：微信公众号事件推送通常**只带 openid 不带 unionid**（除非该公众号绑定到
 * 微信开放平台且平台下发 unionid），因此该事件在纯公众号场景下一般不可达；
 * 保留该语义以覆盖 unionid 可用的部署形态（并与登录流 unionid 合并语义对齐）。
 *
 * 注意：该事件需要被 `@TransactionalEventListener(AFTER_COMMIT)` 异步消费，
 * 因此**所有上下文字段必须在事件对象里自带**，不能依赖 `RequestContext` 的 ThreadLocal。
 *
 * @property tenantId 所属租户 id（webhook 投递 scope，服务端内部值）
 * @property spaceId 所属空间 id（webhook 投递 scope，服务端内部值）
 * @property identityUuid 既有身份的 uuid
 * @property tenantCode 租户 code（便于订阅方识别）
 * @property spaceUuid 空间 uuid
 * @property openid 连接器侧用户标识
 * @property unionid 联合 id（触发补录的键）
 * @property connectorType 连接器类型（weoa）
 * @property weixinEvent echo 微信事件名（subscribe / unsubscribe / text）
 *
 * @author UIAM Team
 */
data class IdentityLinkedEvent(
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
