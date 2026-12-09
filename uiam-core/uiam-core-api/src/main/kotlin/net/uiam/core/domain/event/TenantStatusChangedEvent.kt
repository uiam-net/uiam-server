package net.uiam.core.domain.event

import java.time.OffsetDateTime

/**
 * 租户状态变更事件
 *
 * 当 tenant 被启用/禁用时发布。Webhook 监听器据此推送：
 * - `tenant.activated`（toStatus = 1）
 * - `tenant.suspended`（toStatus = 0）
 *
 * 注意：该事件需要被 `@TransactionalEventListener(AFTER_COMMIT)` 异步消费，
 * 因此所有上下文字段必须自带，不能依赖 `RequestContext` 的 ThreadLocal。
 *
 * @property tenantId 租户内部 id
 * @property tenantCode 租户 code
 * @property tenantName 租户名称
 * @property fromStatus 原状态（0=禁用 / 1=启用）
 * @property toStatus 新状态（0=禁用 / 1=启用）
 *
 * @author UIAM Team
 */
data class TenantStatusChangedEvent(
    val tenantId: Long,
    val tenantCode: String?,
    val tenantName: String?,
    val fromStatus: Int,
    val toStatus: Int,
    val occurredAt: OffsetDateTime = OffsetDateTime.now()
)
