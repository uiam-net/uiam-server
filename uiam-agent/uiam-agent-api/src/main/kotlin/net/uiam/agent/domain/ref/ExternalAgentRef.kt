package net.uiam.agent.domain.ref

/**
 * 外部 Agent 系统映射引用（Task 11 brief 的 `external_agent(system, id)` 二元组，
 * Ref 通用形态）。
 *
 * Agent 可选地映射到外部 Agent 系统（如外部编排平台）内的主键：`system` 为外部
 * 系统标识，`id` 为该系统内的 agent 主键；两者联合唯一
 * （uk_agent_identities_external）。无映射时 Resp 侧整体为 null。
 *
 * @author UIAM Team
 * @since 2026-09-06
 */
data class ExternalAgentRef(
    val system: String? = null,
    val id: String? = null,
)
