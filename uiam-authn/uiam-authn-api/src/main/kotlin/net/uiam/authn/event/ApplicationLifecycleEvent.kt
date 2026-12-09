package net.uiam.authn.event

import java.time.OffsetDateTime

/**
 * 应用状态变更事件（integration-scenarios 024/096）
 *
 * 应用停用/启用时发布。Webhook 监听器据此推送
 * `application.suspended` / `application.activated`。
 *
 * AFTER_COMMIT 异步消费，上下文自带、不依赖 ThreadLocal。
 *
 * @author UIAM Team
 */
data class ApplicationStatusChangedEvent(
    val applicationId: Long,
    val applicationUuid: String?,
    val clientId: String?,
    val tenantId: Long,
    val tenantCode: String?,
    val fromStatus: Int,
    val toStatus: Int,
    val occurredAt: OffsetDateTime = OffsetDateTime.now()
)

/**
 * 应用密钥重置事件（integration-scenarios 023/096）
 *
 * resetSecret 时发布（旧 secret 随哈希替换立即失效，事件只发标识不发密钥原文）。
 * Webhook 监听器据此推送 `application.secret_rotated`，资源方可联动刷新缓存的
 * client 凭证配置。
 *
 * @author UIAM Team
 */
data class ApplicationSecretRotatedEvent(
    val applicationId: Long,
    val applicationUuid: String?,
    val clientId: String?,
    val tenantId: Long,
    val tenantCode: String?,
    val occurredAt: OffsetDateTime = OffsetDateTime.now()
)
