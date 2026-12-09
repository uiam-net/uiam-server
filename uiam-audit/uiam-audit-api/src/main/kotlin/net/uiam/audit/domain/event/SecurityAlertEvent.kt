package net.uiam.audit.domain.event

import java.time.OffsetDateTime

/**
 * 安全告警事件
 *
 * 当触发安全告警（暴力破解、异常登录地、IP 黑名单命中）时发布。
 * Webhook 监听器据此推送 `security.alert` 事件。
 *
 * 注意：该事件需要被 `@TransactionalEventListener(AFTER_COMMIT)` 异步消费，
 * 因此所有上下文字段必须自带，不能依赖 `RequestContext` 的 ThreadLocal。
 *
 * @property alertId 告警记录内部 id
 * @property alertUuid 告警记录对外 uuid
 * @property tenantId 所属租户 id（webhook 投递的 scope；0 表示平台级）
 * @property spaceId 所属空间 id（webhook 投递的 scope；0 表示租户级）
 * @property alertType 告警类型（BRUTE_FORCE / ABNORMAL_LOCATION / IP_BLACKLIST）
 * @property severity 严重等级
 * @property identityId 触发告警的身份 id（可能为空）
 * @property username 触发告警的用户名（可能为空）
 * @property clientIp 触发告警的客户端 IP
 * @property occurredAt 告警发生时间
 *
 * @author UIAM Team
 */
data class SecurityAlertEvent(
    val alertId: Long,
    val alertUuid: String,
    val tenantId: Long?,
    val spaceId: Long,
    val alertType: String?,
    val severity: String,
    val identityId: Long?,
    val username: String?,
    val clientIp: String?,
    val occurredAt: OffsetDateTime?
)
