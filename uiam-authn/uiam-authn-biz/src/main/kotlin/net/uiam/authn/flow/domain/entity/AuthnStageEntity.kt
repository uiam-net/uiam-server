package net.uiam.authn.flow.domain.entity

import java.io.Serializable
import java.time.LocalDateTime

/**
 * 认证阶段（stage）实体（17-authn-flow 域）
 *
 * 一行 = 一个带类型的参数化配置实例：[stageType] 决定执行器形状，
 * [config] 是该类型参数化配置的 JSON 原文（null = 类型默认配置）。
 * stage 经 `authn_flow_stage_bindings` 按 order_num 挂入 flow。
 *
 * @author UIAM Team
 * @since 2026-09-19
 */
data class AuthnStageEntity(

    var id: Long? = null,
    var uuid: String? = null,
    /** 租户ID（0=系统内置默认，跨租户共享） */
    var tenantId: Long? = null,
    /** 显示名 */
    var name: String? = null,
    /** 阶段类型（IDENTIFICATION/MFA_VALIDATE/TENANT_SELECTION/METHOD_CHOOSER） */
    var stageType: String,
    /** 类型参数化配置，JSON 原文，null=类型默认 */
    var config: String? = null,
    /** 是否启用 */
    var enabled: Boolean = true,
    var createdBy: Long? = null,
    var updatedBy: Long? = null,
    var createdAt: LocalDateTime? = null,
    var updatedAt: LocalDateTime? = null,
    var deletedAt: LocalDateTime? = null,
) : Serializable {

    /**
     * 是否启用且未删除
     */
    fun isActive(): Boolean = enabled && deletedAt == null
}
