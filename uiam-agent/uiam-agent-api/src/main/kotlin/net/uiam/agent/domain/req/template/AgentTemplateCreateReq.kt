package net.uiam.agent.domain.req.template

import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.Size

/**
 * 创建 Agent 模板请求
 *
 * 版本化语义：同 code 的修订走"新版本行"（code+version 唯一，
 * uk_agent_templates_tenant_code_version），不复活旧行。
 *
 * [roleIds] 为角色内部 Long id 数组（裁决 R6：uuid→内部 id 的解析属 authz 域
 * API 缺口，P8 补；在此之前创建/修订模板直接传角色内部 id）。
 *
 * @author UIAM Team
 * @since 2026-09-06
 */
data class AgentTemplateCreateReq(
    /**
     * 模板业务编码（跨系统引用键；同租户 + version 维度唯一）
     */
    @field:NotBlank(message = "模板编码不能为空")
    @field:Size(max = 64, message = "模板编码长度不能超过64个字符")
    val code: String,

    /**
     * 模板名
     */
    @field:NotBlank(message = "模板名不能为空")
    @field:Size(max = 100, message = "模板名长度不能超过100个字符")
    val name: String,

    /**
     * 语义化版本（如 1.2.0；缺省按 DB 默认 1.0.0 语义由服务端补齐）
     */
    @field:NotBlank(message = "模板版本不能为空")
    @field:Size(max = 32, message = "模板版本长度不能超过32个字符")
    val version: String,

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
     * 模板绑定角色内部 id 数组（实例化时写入 authz_subject_roles，裁决 R6）
     */
    val roleIds: List<Long>? = null,

    /**
     * 实例化 application 的 allowed_scopes
     */
    val scopes: List<String>? = null,

    /**
     * 行为边界：denied_actions/requires_approval_for/max_data_classification
     */
    val boundary: Map<String, Any>? = null,

    /**
     * 是否允许委托（缺省 false，对齐 DB 默认 0）
     */
    val allowDelegation: Boolean? = null,

    /**
     * 最大 token TTL（秒；缺省 900，对齐 DB 默认）
     */
    val maxTokenTtlSeconds: Int? = null,

    /**
     * 最大会话 TTL（秒；缺省 1800，对齐 DB 默认）
     */
    val maxSessionTtlSeconds: Int? = null,

    /**
     * 最大委托深度（缺省 3，对齐 DB 默认）
     */
    val maxDelegationDepth: Int? = null,

    /**
     * 风险等级：LOW / MEDIUM / HIGH / CRITICAL（缺省 MEDIUM，对齐 DB 默认）
     */
    @field:Size(max = 16, message = "风险等级长度不能超过16个字符")
    val riskLevel: String? = null,

    /**
     * 实例化默认自主度分级：L0_READONLY / L1_SUPERVISED / L2_BOUNDED / L3_AUTONOMOUS（缺省 L1_SUPERVISED）
     */
    @field:Size(max = 24, message = "默认自主度等级长度不能超过24个字符")
    val defaultAutonomyLevel: String? = null,

    /**
     * 状态：1=启用，0=禁用（缺省 1）
     */
    val status: Int? = null
)
