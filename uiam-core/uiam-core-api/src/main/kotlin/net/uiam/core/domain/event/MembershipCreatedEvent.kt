package net.uiam.core.domain.event

import java.time.OffsetDateTime

/**
 * Membership 创建事件
 *
 * 当用户被加入某个 tenant/space 时发布。Webhook 监听器据此推送 `user.created` 事件。
 *
 * 注意：该事件需要被 `@TransactionalEventListener(AFTER_COMMIT)` 异步消费，
 * 因此**所有上下文字段必须在事件对象里自带**，不能依赖 `RequestContext` 的 ThreadLocal
 * （消费时已是不同线程）。
 *
 * @property membershipId membership 内部 id
 * @property membershipUuid membership 对外 uuid
 * @property tenantId 所属租户 id（webhook 投递的 scope）
 * @property spaceId 所属空间 id（webhook 投递的 scope；为 0 表示租户级）
 * @property tenantCode 租户 code（便于订阅方识别）
 * @property identityId 全局身份 id
 * @property username tenant 内用户名
 * @property memberType 成员类型（STANDARD / ADMIN / EXTERNAL / SERVICE_ACCOUNT / POSITION）
 * @property source 创建来源（createWithProfile / createPositionAccount / createExternalMember）
 *
 * @author UIAM Team
 */
data class MembershipCreatedEvent(
    val membershipId: Long,
    val membershipUuid: String,
    val tenantId: Long,
    val spaceId: Long,
    val tenantCode: String?,
    val identityId: Long,
    val username: String,
    val memberType: String,
    val source: String,
    val occurredAt: OffsetDateTime = OffsetDateTime.now()
)
