package net.uiam.agent.domain.req

import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.Pattern
import jakarta.validation.constraints.Size

/**
 * 从模板实例化 Agent 请求（Agent 主体模型四件套入口）
 *
 * 一个事务内完成：模板读取 + 配额校验 + owner 解析 + M2M OAuth 应用创建（自动带
 * SA membership）+ 模板角色指派 + Agent 治理登记行落库。
 *
 * JSON 字段为 snake_case（全局 SNAKE_CASE 命名策略）：`template_uuid`、`agent_code`、
 * `display_name`、`owner_team_uuid`、`owner_user_uuid`、`external_agent_system` 等。
 *
 * @author UIAM Team
 * @since 2026-09-06
 */
data class AgentInstantiateReq(
    /**
     * 实例化来源模板 uuid（agent_templates.uuid；与 [templateCode] 二选一，系统内置模板 tenant_id=0 全租户可实例化）
     */
    val templateUuid: String? = null,

    /**
     * 实例化来源模板业务编码（agent_templates.code；与 [templateUuid] 二选一，租户私有优先、回落系统内置模板）
     */
    @field:Size(max = 64, message = "模板编码长度不能超过64个字符")
    val templateCode: String? = null,

    /**
     * 模板版本号（仅配合 [templateCode] 使用，缺省取该编码最新有效版本）
     */
    @field:Size(max = 32, message = "模板版本长度不能超过32个字符")
    val templateVersion: String? = null,

    /**
     * 租户内业务编码（可空：缺省由 clientId 尾 8 位派生 `agent-{尾8}`）。
     * 非空时同时用作 OAuth clientId 的后缀（`agent-{agentCode}`），故字符集
     * 与应用编码一致（小写字母/数字/连字符）。
     */
    @field:Size(max = 64, message = "agent 编码长度不能超过64个字符")
    @field:Pattern(regexp = "^[a-z0-9-]+$", message = "agent 编码只能包含小写字母、数字和连字符")
    val agentCode: String? = null,

    /**
     * 展示名（数字员工名；缺省时应用名回落到 agentCode/clientId）
     */
    @field:Size(max = 200, message = "展示名长度不能超过200个字符")
    val displayName: String? = null,

    /**
     * 用途说明
     */
    @field:Size(max = 500, message = "描述长度不能超过500个字符")
    val description: String? = null,

    /**
     * 责任团队组织 uuid（org_organizations.uuid，可选；传入时须属于当前租户）
     */
    val ownerTeamUuid: String? = null,

    /**
     * 责任管理人 uuid（兼容 identity_identities.uuid 与当前租户 identity_memberships.uuid）
     */
    @field:NotBlank(message = "owner 用户 uuid 不能为空")
    val ownerUserUuid: String,

    /**
     * 智能体身份码（可选；10 级 OID 串，结构校验后规范化为大写存储）
     */
    @field:Size(max = 64, message = "智能体身份码长度不能超过64个字符")
    val aic: String? = null,

    /**
     * 外部 Agent 系统标识（缺省冲突检查按外部系统进行）
     */
    @field:Size(max = 32, message = "外部 Agent 系统标识长度不能超过32个字符")
    val externalAgentSystem: String? = null,

    /**
     * 外部系统内该 agent 的主键（与 externalAgentSystem 联合唯一）
     */
    @field:Size(max = 128, message = "外部 Agent 主键长度不能超过128个字符")
    val externalAgentId: String? = null,

    /**
     * 所属 Space UUID（或兼容内部 id 字符串；缺省取当前请求上下文 Space，两者皆空报校验错误）
     */
    val spaceId: String? = null,

    /**
     * 自主度分级覆盖（L0_READONLY / L1_SUPERVISED / L2_BOUNDED / L3_AUTONOMOUS；缺省取模板 default_autonomy_level）
     */
    @field:Size(max = 24, message = "自主度等级长度不能超过24个字符")
    val autonomyLevel: String? = null,

    /**
     * 实例级只严不宽行为边界覆盖（denied_actions / requires_approval_for / max_data_classification）
     */
    val boundaryOverride: Map<String, Any>? = null,

    /**
     * 实例级最大 Access Token TTL 覆盖（秒，只能比模板更短）
     */
    val maxTokenTtlOverride: Int? = null
)
