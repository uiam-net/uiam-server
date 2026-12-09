package net.uiam.agent.domain.resp

import com.fasterxml.jackson.annotation.JsonIgnore
import com.fasterxml.jackson.annotation.JsonProperty
import java.time.OffsetDateTime

/**
 * AI 服务定义（AgentTemplate）响应 DTO
 *
 * 对外暴露的模板信息（id 为 uuid 字符串）。裁决 R6：
 * `role_ids`（角色内部 Long id 数组）不对外——只出 [rolesCount] 计数，
 * 内部数组走 `@JsonIgnore` 双轨字段 [internalRoleIds]，供 Task 7 实例化链路
 * 从 Resp 的 internal 字段取用（uuid→内部 id 解析属 authz 域 API 缺口，P8 补）。
 *
 * @author UIAM Team
 * @since 2026-09-06
 */
data class AgentTemplateResp(
    @field:JsonProperty("id")
    val id: String? = null,

    @field:JsonIgnore
    val internalId: Long? = null,

    /** 模板业务编码（外部自然键，同 clientId 例外条款） */
    val code: String? = null,

    /** 模板名 */
    val name: String? = null,

    /** 语义化版本（如 1.2.0） */
    val version: String? = null,

    /** 展示名（给人类看） */
    val displayName: String? = null,

    /** 模板描述 */
    val description: String? = null,

    /** 实例化 application 的 allowed_scopes */
    val scopes: List<String>? = null,

    /** 行为边界：denied_actions/requires_approval_for/max_data_classification */
    val boundary: Map<String, Any>? = null,

    /** 是否允许委托 */
    val allowDelegation: Boolean? = null,

    /** 最大 token TTL（秒） */
    val maxTokenTtlSeconds: Int? = null,

    /** 最大会话 TTL（秒） */
    val maxSessionTtlSeconds: Int? = null,

    /** 最大委托深度 */
    val maxDelegationDepth: Int? = null,

    /** 风险等级：LOW / MEDIUM / HIGH / CRITICAL */
    val riskLevel: String? = null,

    /** 实例化默认自主度分级 */
    val defaultAutonomyLevel: String? = null,

    /** 状态：1=启用，0=禁用 */
    val status: Int? = null,

    /** 模板绑定角色数（role_ids 明细不对外，裁决 R6） */
    val rolesCount: Int? = null,

    /** 模板绑定角色内部 id 数组（不序列化，裁决 R6；实例化链路内部取用） */
    @field:JsonIgnore
    val internalRoleIds: List<Long>? = null,

    val createdAt: OffsetDateTime? = null,

    /** 租户 uuid（null = tenant_id=0 的系统内置模板） */
    val tenantId: String? = null,

    @field:JsonIgnore
    val internalTenantId: Long? = null
)
