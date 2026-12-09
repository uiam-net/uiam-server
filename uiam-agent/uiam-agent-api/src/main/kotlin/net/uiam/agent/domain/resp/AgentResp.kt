package net.uiam.agent.domain.resp

import com.fasterxml.jackson.annotation.JsonIgnore
import net.uiam.agent.domain.ref.AgentTemplateRef
import net.uiam.agent.domain.ref.AicRef
import net.uiam.agent.domain.ref.ExternalAgentRef
import net.uiam.agent.domain.ref.OwnerRef
import java.time.OffsetDateTime

/**
 * Agent（登记行）响应 DTO（Task 11 brief 的嵌套 Ref 形态）
 *
 * Agent 主体模型的对外契约形态：自标识与关联一律 uuid 化 XxxRef 小对象
 * （`aic: AicRef` / `template: AgentTemplateRef` / `owner: OwnerRef{team, user}` /
 * `external_agent: ExternalAgentRef`，UUID-only 契约）；内部雪花 id 走
 * `@JsonIgnore internalXxxId` 双轨字段（同 [AgentIdentityResp] 的裁定）。
 * `agentCode` 为外部自然键字符串，不受 UUID-only 契约限制（同 `clientId`
 * 例外条款）。
 *
 * @author UIAM Team
 * @since 2026-09-06
 */
data class AgentResp(
    /** 公开 ID（UUIDv7） */
    val id: String? = null,

    @field:JsonIgnore
    val internalId: Long? = null,

    /** 租户内业务编码（外部 agentName 解析键） */
    val agentCode: String? = null,

    /** 展示名（数字员工名） */
    val displayName: String? = null,

    /** 用途说明 */
    val description: String? = null,

    /** 生命周期状态：ACTIVE / SUSPENDED / RETIRED / ORPHANED */
    val lifecycleStatus: String? = null,

    /** 智能体身份码引用（编码 + 当前状态） */
    val aic: AicRef? = null,

    /** 实例化来源模板引用（uuid/code/name/version） */
    val template: AgentTemplateRef? = null,

    @field:JsonIgnore
    val internalTemplateId: Long? = null,

    /** OAuth2 载体应用 uuid（authn_applications.uuid） */
    val applicationId: String? = null,

    @field:JsonIgnore
    val internalApplicationId: Long? = null,

    /** 归属引用（责任团队组织 + 责任管理人身份） */
    val owner: OwnerRef? = null,

    @field:JsonIgnore
    val internalOwnerTeamId: Long? = null,

    @field:JsonIgnore
    val internalOwnerUserId: Long? = null,

    /** 是否允许委托（模板带入） */
    val allowDelegation: Boolean? = null,

    /** 委托深度上限（模板带入） */
    val maxDelegationDepth: Int? = null,

    /** 外部 Agent 系统映射（system + id；无映射为 null） */
    val externalAgent: ExternalAgentRef? = null,

    /** 登记来源：MANUAL / REGISTRY */
    val source: String? = null,

    /** 上次权限 review 时间 */
    val lastReviewedAt: OffsetDateTime? = null,

    val createdAt: OffsetDateTime? = null,

    /** 租户 uuid（Agent 登记行为租户私有数据） */
    val tenantId: String? = null,

    @field:JsonIgnore
    val internalTenantId: Long? = null,

    /** 所属 Space uuid */
    val spaceId: String? = null,

    @field:JsonIgnore
    val internalSpaceId: Long? = null,

    /** 自主度分级：L0_READONLY / L1_SUPERVISED / L2_BOUNDED / L3_AUTONOMOUS */
    val autonomyLevel: String? = null,

    /** 合并模板与实例覆盖后的生效行为边界 */
    val effectiveBoundary: Map<String, Any>? = null,

    /** 合并模板与实例覆盖后的生效最大 Token TTL（秒） */
    val effectiveMaxTokenTtlSeconds: Int? = null
)
