package net.uiam.core.domain.event

import java.time.OffsetDateTime

/**
 * Membership 更新事件
 *
 * 当 tenant/space 内成员的关键属性（memberType / status）被修改时发布。
 * Webhook 监听器据此推送 `user.updated` 事件。
 *
 * 注意：该事件需要被 `@TransactionalEventListener(AFTER_COMMIT)` 异步消费，
 * 因此所有上下文字段必须自带，不能依赖 `RequestContext` 的 ThreadLocal。
 *
 * @property membershipId membership 内部 id
 * @property membershipUuid membership 对外 uuid
 * @property tenantId 所属租户 id（webhook 投递的 scope）
 * @property spaceId 所属空间 id（webhook 投递的 scope；为 0 表示租户级）
 * @property tenantCode 租户 code
 * @property username tenant 内用户名
 * @property changes 变更字段（field → newValue），仅包含被改动的字段
 *
 * @author UIAM Team
 */
data class MembershipUpdatedEvent(
    val membershipId: Long,
    val membershipUuid: String,
    val tenantId: Long,
    val spaceId: Long,
    val tenantCode: String?,
    val username: String,
    val changes: Map<String, Any?>,
    val occurredAt: OffsetDateTime = OffsetDateTime.now()
)
