package net.uiam.core.domain.event

import java.time.OffsetDateTime

/**
 * 身份识别 webhook 载荷契约（task-8：weoa 公众号事件 → `identity.*` webhook）。
 *
 * 实现类是 Spring ApplicationEvent，由 connector 模块（无登录态、脱离 RequestContext）
 * 发布，`@TransactionalEventListener(AFTER_COMMIT)` 消费——因此 **scope（tenantId/spaceId
 * 内部 Long）与全部对外字段都必须自带在事件对象上**，消费时不查 ThreadLocal、不回查 DB。
 *
 * payload 契约（资源方客户识别落库依赖，勿改字段名）：
 * - `identity_uuid`：身份 uuid（UUIDv7）
 * - `tenant_code`：租户 code（自然键）
 * - `space_uuid`：空间 uuid
 * - `openid`：连接器侧用户标识
 * - `unionid`：联合 id（微信事件推送通常不携带，可为 null）
 * - `connector_type`：连接器类型（如 "weoa"）
 * - `occurred_at`：ISO-8601 时间戳
 * - `event`：echo 微信事件名（subscribe / unsubscribe / text）
 *
 * uuid-only：payload 值全部为 String 或 null，**零雪花 Long**；
 * tenantId/spaceId 仅作为 webhook 投递 scope 参数在服务端内部使用。
 *
 * @author UIAM Team
 * @since 2026-09-07
 */
interface IdentityWebhookPayload {

    /** webhook 投递 scope：所属租户 id（服务端内部值，不进 payload） */
    val tenantId: Long

    /** webhook 投递 scope：所属空间 id（服务端内部值，不进 payload） */
    val spaceId: Long

    /** 身份 uuid（UUIDv7） */
    val identityUuid: String

    /** 租户 code */
    val tenantCode: String?

    /** 空间 uuid */
    val spaceUuid: String?

    /** 连接器侧用户标识（openid） */
    val openid: String

    /** 联合 id（微信事件推送通常不携带） */
    val unionid: String?

    /** 连接器类型 */
    val connectorType: String

    /** echo 微信事件名 */
    val weixinEvent: String

    /** 事件发生时间 */
    val occurredAt: OffsetDateTime

    /** 组装 uuid-only 的 webhook payload（字段名即契约，勿改） */
    fun toWebhookPayload(): Map<String, Any?> = linkedMapOf(
        "identity_uuid" to identityUuid,
        "tenant_code" to tenantCode,
        "space_uuid" to spaceUuid,
        "openid" to openid,
        "unionid" to unionid,
        "connector_type" to connectorType,
        "occurred_at" to occurredAt.toString(),
        "event" to weixinEvent,
    )
}
