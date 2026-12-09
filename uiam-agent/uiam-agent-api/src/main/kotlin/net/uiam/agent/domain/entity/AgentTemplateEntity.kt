package net.uiam.agent.domain.entity

import java.time.OffsetDateTime

/**
 * AI 服务定义（AgentTemplate）实体
 *
 * 映射 agent_templates 表（P6 Agent 主体模型）：权限包 + 行为边界 + 治理默认值，版本化。
 * tenant_id=0 为系统内置模板（全局共享），实例化时模板 role_ids/scopes/boundary
 * 落到 authz_subject_roles、application allowed_scopes 与 agent 登记行。
 *
 * 字段说明：
 * - [code]: 业务编码（跨系统引用键；tenant_id=0 时全局唯一，DB 约束
 *   uk_agent_templates_tenant_code_version）；
 * - [version]: 语义化版本（如 1.2.0），修订走"新版本行"语义，不复活旧行；
 * - [roleIds]/[scopes]/[boundary]: 原始 JSON 文本，序列化/反序列化在 service 层做
 *   （与 authn_applications.allowed_scopes 的存储惯例一致，仓储不解析 JSON）；
 * - [riskLevel]: 风险等级，见 RISK_* 常量。
 *
 * @author UIAM Team
 * @since 2026-09-06
 */
data class AgentTemplateEntity(
    var id: Long? = null,

    /** 公开 ID（UUIDv7） */
    var uuid: String? = null,

    var tenantId: Long? = null,

    /** 业务编码（跨系统引用键；tenant_id=0 时全局唯一） */
    var code: String? = null,

    /** 模板名 */
    var name: String? = null,

    var displayName: String? = null,

    var description: String? = null,

    /** 语义化版本（如 1.2.0） */
    var version: String? = null,

    /** JSON 数组：模板绑定角色 id（实例化时写入 authz_subject_roles）——原始 JSON 文本 */
    var roleIds: String? = null,

    /** JSON 数组：实例化 application 的 allowed_scopes——原始 JSON 文本 */
    var scopes: String? = null,

    /** JSON：denied_actions/requires_approval_for/max_data_classification——原始 JSON 文本 */
    var boundary: String? = null,

    /** 是否允许委托 */
    var allowDelegation: Boolean? = null,

    var maxTokenTtlSeconds: Int? = null,

    var maxSessionTtlSeconds: Int? = null,

    var maxDelegationDepth: Int? = null,

    /** 风险等级：LOW / MEDIUM / HIGH / CRITICAL */
    var riskLevel: String? = null,

    /** 实例化默认自主度分级：L0_READONLY / L1_SUPERVISED / L2_BOUNDED / L3_AUTONOMOUS */
    var defaultAutonomyLevel: String? = "L1_SUPERVISED",

    /** 状态：1=启用，0=禁用 */
    var status: Int? = null,

    var createdBy: Long? = null,

    var updatedBy: Long? = null,

    var createdAt: OffsetDateTime? = null,

    var updatedAt: OffsetDateTime? = null,

    /** 删除时间（软删除，null = 未删除） */
    var deletedAt: OffsetDateTime? = null
) {
    companion object {
        const val RISK_LOW = "LOW"; const val RISK_MEDIUM = "MEDIUM"; const val RISK_HIGH = "HIGH"; const val RISK_CRITICAL = "CRITICAL"
    }
}
