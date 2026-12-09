package net.uiam.authn.flow.engine

/**
 * 认证 flow 生命周期事件（task-10，spec §九审计事件）
 *
 * 纯值对象，经 ApplicationEventPublisher 发布（与 [net.uiam.authn.domain.event.LoginSucceededEvent]
 * 同范式：authn 不依赖 audit，跨模块走 Spring 事件解耦）。本期监听器不接入，
 * 引擎发布前落 INFO 日志；audit 侧接入为后续任务。
 *
 * kind 取值（FlowLifecycleEvents 常量）：STARTED / STAGE_PASSED / STAGE_SKIPPED /
 * FLOW_COMPLETED / DENIED / RETRY_LIMIT / FLOW_EXPIRED。
 *
 * @property kind 事件类型（枚举名字符串）
 * @property flowSlug flow 编码
 * @property tenantCode 租户编码（会话固化为空时 null）
 * @property bindingUuid 关联的流程-阶段绑定 uuid（flow 级事件为 null）
 * @property detail 补充说明（跳过原因 / 拒绝策略名 / 重试计数等）
 *
 * @author UIAM Team
 * @since 2026-09-19
 */
data class FlowLifecycleEvent(
    val kind: String,
    val flowSlug: String,
    val tenantCode: String?,
    val bindingUuid: String?,
    val detail: String?,
)

/** [FlowLifecycleEvent].kind 取值 */
object FlowLifecycleEvents {
    const val STARTED = "STARTED"
    const val STAGE_PASSED = "STAGE_PASSED"
    const val STAGE_SKIPPED = "STAGE_SKIPPED"
    const val FLOW_COMPLETED = "FLOW_COMPLETED"
    const val DENIED = "DENIED"
    const val RETRY_LIMIT = "RETRY_LIMIT"
    const val FLOW_EXPIRED = "FLOW_EXPIRED"
}
