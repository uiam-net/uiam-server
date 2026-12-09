package net.uiam.agent.domain.ref

/**
 * Agent 模板最小引用对象（uuid 化关联引用，Ref 通用形态）。
 *
 * 用于其他资源的 Resp 中需要携带 Agent 模板引用的场景：字段用语义名（如 `template`），
 * 不再暴露雪花 `templateId: Long`。
 *
 * @author UIAM Team
 * @since 2026-09-06
 */
data class AgentTemplateRef(
    val uuid: String,
    val code: String? = null,
    val name: String? = null,
    val version: String? = null,
)
