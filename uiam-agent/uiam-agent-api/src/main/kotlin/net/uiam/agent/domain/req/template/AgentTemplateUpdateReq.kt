package net.uiam.agent.domain.req.template

import jakarta.validation.constraints.Size

/**
 * 更新 Agent 模板请求（字段全部可选，null = 不变）
 *
 * 刻意不含 code/version/role_ids/allow_delegation/TTL/delegation_depth：
 * - code/version 不可变——修订走"新版本行"语义（新建一条 code+version 行）；
 * - role_ids 与治理默认值（allow_delegation/TTL/深度）属模板授权语义，
 *   修改须走新版本行评审，不随本端点变更。
 *
 * 可更新字段：display_name / description / scopes / boundary / risk_level / status。
 *
 * @author UIAM Team
 * @since 2026-09-06
 */
data class AgentTemplateUpdateReq(
    /**
     * 展示名（给人类看）
     */
    @field:Size(max = 200, message = "展示名长度不能超过200个字符")
    val displayName: String? = null,

    /**
     * 模板描述
     */
    val description: String? = null,

    /**
     * 实例化 application 的 allowed_scopes
     */
    val scopes: List<String>? = null,

    /**
     * 行为边界：denied_actions/requires_approval_for/max_data_classification
     */
    val boundary: Map<String, Any>? = null,

    /**
     * 风险等级：LOW / MEDIUM / HIGH / CRITICAL
     */
    @field:Size(max = 16, message = "风险等级长度不能超过16个字符")
    val riskLevel: String? = null,

    /**
     * 实例化默认自主度分级：L0_READONLY / L1_SUPERVISED / L2_BOUNDED / L3_AUTONOMOUS
     */
    @field:Size(max = 24, message = "默认自主度等级长度不能超过24个字符")
    val defaultAutonomyLevel: String? = null,

    /**
     * 状态：1=启用，0=禁用
     */
    val status: Int? = null
)
