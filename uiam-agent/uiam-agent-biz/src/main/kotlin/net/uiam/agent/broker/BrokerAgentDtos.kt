package net.uiam.agent.broker

import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.Size
import java.time.OffsetDateTime

/**
 * 托管型数字员工（PLATFORM_HOSTED）幂等登记/更新请求（Batch 2A）。
 *
 * 严格遵守 UUID-only 外部契约与只严不宽同步原则：
 * 再次 PUT 同步时仅更新元数据（展示名、描述、归属团队等），绝不解封已被管理员/风控
 * SUSPENDED/ORPHANED 的 Agent，也绝不提升已被降级的 autonomy_level。
 */
data class BrokerAgentUpsertReq(
    @field:NotBlank(message = "display_name 不能为空")
    @field:Size(max = 200, message = "display_name 长度不能超过 200")
    val displayName: String = "",

    @field:Size(max = 2000, message = "description 长度不能超过 2000")
    val description: String? = null,

    /** 租户内业务编码（可选，未传时默认由 externalAgentId 规范化生成） */
    @field:Size(max = 64, message = "agent_code 长度不能超过 64")
    val agentCode: String? = null,

    /** 外部 Agent 系统标识（可选，默认取调用方 Broker client_id） */
    @field:Size(max = 32, message = "external_agent_system 长度不能超过 32")
    val externalAgentSystem: String? = null,

    /** 岗位模板 UUID（可选，与 templateCode 二选一） */
    val templateUuid: String? = null,

    /** 岗位模板编码（可选，租户私有优先、回落系统模板） */
    val templateCode: String? = null,

    /** 归属 Space UUID（可选，未传时取 RequestContext 空间或租户默认空间） */
    val spaceUuid: String? = null,

    /** 责任管理人 UUID（identity_identities.uuid 或 identity_memberships.uuid；可选） */
    val ownerUserUuid: String? = null,

    /** 责任部门 UUID（org_organizations.uuid；传入时自动挂载组织树 DataScope） */
    val ownerTeamUuid: String? = null,

    /** 期望自主度：L0_READONLY / L1_SUPERVISED / L2_BOUNDED / L3_AUTONOMOUS（更新时只严不宽） */
    val autonomyLevel: String? = null,

    /** 是否允许代表人类委托（可选，默认随模板或 true） */
    val allowDelegation: Boolean? = null,

    /** 最大委托链深度（1..3，可选） */
    val maxDelegationDepth: Int? = null,

    /** 实例级行为边界覆盖（更新时只严不宽合并） */
    val boundaryOverride: Map<String, Any?>? = null,

    /** 实例级最大 Token TTL 覆盖（秒，更新时只严不宽） */
    val maxTokenTtlOverride: Int? = null
)

/**
 * 托管型数字员工响应（UUID-only，无雪花 Long id）。
 */
data class BrokerAgentResp(
    val agentUuid: String,
    val externalAgentId: String,
    val externalAgentSystem: String? = null,
    val agentCode: String? = null,
    val displayName: String? = null,
    val description: String? = null,
    val hostingMode: String,
    val lifecycleStatus: String,
    val autonomyLevel: String,
    val allowDelegation: Boolean,
    val maxDelegationDepth: Int? = null,
    val spaceUuid: String? = null,
    val templateUuid: String? = null,
    val membershipUuid: String? = null,
    val ownerUserUuid: String? = null,
    val ownerTeamUuid: String? = null,
    val created: Boolean = false,
    val updatedAt: OffsetDateTime? = null
)

/**
 * 托管型数字员工退役归档响应（UUID-only）。
 */
data class BrokerAgentRetireResp(
    val agentUuid: String,
    val externalAgentId: String,
    val lifecycleStatus: String,
    val retired: Boolean = true
)
