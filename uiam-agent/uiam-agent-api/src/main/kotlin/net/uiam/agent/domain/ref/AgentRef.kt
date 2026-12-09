package net.uiam.agent.domain.ref

/**
 * Agent 最小引用对象（uuid 化关联引用，Ref 通用形态）。
 *
 * 用于其他资源的 Resp 中需要携带 Agent 引用的场景：字段用语义名（如 `agent`），
 * 不再暴露雪花 `agentId: Long`。
 *
 * @author UIAM Team
 * @since 2026-09-06
 */
data class AgentRef(
    val uuid: String,
    val code: String? = null,
    val displayName: String? = null,
)
