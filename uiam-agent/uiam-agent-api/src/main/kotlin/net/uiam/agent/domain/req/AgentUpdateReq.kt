package net.uiam.agent.domain.req

import jakarta.validation.constraints.Pattern
import jakarta.validation.constraints.Size

/**
 * 更新 Agent 治理元数据请求（/admv1/agents/{uuid} PUT）
 *
 * 仅 [displayName]/[description]/[agentCode] 可变；aic、外部映射、owner、
 * 模板与应用绑定均不可经此端点变更（owner 走 transfer-owner，生命周期走
 * suspend/activate/retire）。[agentCode] 租户内唯一（uk_agent_identities_agent_code），
 * 撞码 → `AGENT_CODE_DUPLICATED`（30039）。
 *
 * JSON 字段为 snake_case（全局 SNAKE_CASE 命名策略）：`display_name`、`agent_code`。
 *
 * @author UIAM Team
 * @since 2026-09-06
 */
data class AgentUpdateReq(
    /**
     * 展示名（数字员工名）
     */
    @field:Size(max = 200, message = "展示名长度不能超过200个字符")
    val displayName: String? = null,

    /**
     * 用途说明
     */
    @field:Size(max = 500, message = "描述长度不能超过500个字符")
    val description: String? = null,

    /**
     * 租户内业务编码（可空 = 不变更；字符集与应用编码一致，非空时唯一性预检）
     */
    @field:Size(max = 64, message = "agent 编码长度不能超过64个字符")
    @field:Pattern(regexp = "^[a-z0-9-]+$", message = "agent 编码只能包含小写字母、数字和连字符")
    val agentCode: String? = null
)
