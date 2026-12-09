package net.uiam.agent.domain.event

import java.time.OffsetDateTime

/**
 * Agent 生命周期事件
 *
 * Agent 关键状态变化（创建 / 激活 / 停用 / 退役 / 孤儿化 / 归属转移 / 凭据轮换）及
 * AIC 注册 / 撤销时发布，Webhook 监听器据此推送 `agent.*` 事件族。
 *
 * 注意：该事件需要被 `@TransactionalEventListener(AFTER_COMMIT)` 异步消费，
 * 因此**所有上下文字段必须在事件对象里自带**，不能依赖 `RequestContext` 的 ThreadLocal
 * （消费时已是不同线程）。
 *
 * @property eventType 事件类型（agent.created / agent.activated / agent.suspended / agent.retired / agent.orphaned / agent.owner-transferred / agent.credentials-rotated / agent.aic-registered / agent.aic-revoked）
 * @property agentId agent 登记行 uuid（对外 id）
 * @property agentCode agent code（便于订阅方识别，可能为空）
 * @property tenantId 所属租户 id（webhook 投递的 scope）
 * @property tenantCode 租户 code（便于订阅方识别）
 * @property spaceId 所属空间 id（webhook 投递的 scope）
 * @property ownerTeamUuid 归属团队 uuid（无归属团队时为空）
 * @property ownerUserUuid 归属用户 uuid（无归属用户时为空）
 * @property occurredAt 事件发生时间
 *
 * @author UIAM Team
 * @since 2026-09-06
 */
data class AgentLifecycleEvent(
    val eventType: String,
    val agentId: String,
    val agentCode: String?,
    val tenantId: Long,
    val tenantCode: String?,
    val spaceId: Long,
    val ownerTeamUuid: String?,
    val ownerUserUuid: String?,
    val occurredAt: OffsetDateTime = OffsetDateTime.now(),
)
