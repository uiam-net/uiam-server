package net.uiam.agent.domain.req

import jakarta.validation.constraints.NotBlank

/**
 * Agent owner 转移请求（/admv1/agents/{uuid}/transfer-owner）
 *
 * 新归属团队与归属人均为必填（与实例化同语义）；ORPHANED 状态的 Agent
 * 转移归属即复活为 ACTIVE。归属解析失败 → `AGENT_OWNER_REQUIRED`（30035）。
 *
 * JSON 字段为 snake_case（全局 SNAKE_CASE 命名策略）：`owner_team_uuid`、`owner_user_uuid`。
 *
 * @author UIAM Team
 * @since 2026-09-06
 */
data class AgentTransferOwnerReq(
    /**
     * 新责任团队组织 uuid（org_organizations.uuid，须属于当前租户）
     */
    @field:NotBlank(message = "owner 团队 uuid 不能为空")
    val ownerTeamUuid: String,

    /**
     * 新责任管理人身份 uuid（identity_identities.uuid）
     */
    @field:NotBlank(message = "owner 用户 uuid 不能为空")
    val ownerUserUuid: String
)
