package net.uiam.authn.flow.domain.entity

import java.io.Serializable
import java.time.LocalDateTime

/**
 * 认证策略（policy）实体（17-authn-flow 域）
 *
 * 一行 = 一条挂载在 flow / 流程-阶段绑定上的准入条件：[condition]
 * （SpEL，null=恒真）成立时按 [mode] 放行或拒绝（REQUIRE 不满足→跳过该
 * binding；DENY 不满足→终止 flow）。空间作用域可空（null=租户全局）。
 *
 * @author UIAM Team
 * @since 2026-09-19
 */
data class AuthnPolicyEntity(

    var id: Long? = null,
    var uuid: String? = null,
    /** 租户ID（0=系统内置默认，跨租户共享） */
    var tenantId: Long? = null,
    /** 空间ID（null=租户全局） */
    var spaceId: Long? = null,
    /** 显示名 */
    var name: String? = null,
    /** 策略模式（REQUIRE/DENY） */
    var mode: String = "REQUIRE",
    /** SpEL 条件表达式，null=恒真 */
    var condition: String? = null,
    /**
     * 结果反转（spec §七）：true 时条件真值取反后再参与 REQUIRE/DENY 判定。
     * 列存于 `authn_flow_policy_bindings.negate`（策略本体无此列），
     * 引擎按 binding 组装策略集时注入；脱离 binding 场景默认 false。
     */
    var negate: Boolean = false,
    /** 是否启用 */
    var enabled: Boolean = true,
    var createdBy: Long? = null,
    var updatedBy: Long? = null,
    var createdAt: LocalDateTime? = null,
    var updatedAt: LocalDateTime? = null,
    var deletedAt: LocalDateTime? = null,
) : Serializable {

    /**
     * 是否拒绝型策略（DENY 不满足 → 终止 flow）
     */
    fun isDeny(): Boolean = mode == "DENY"

    /**
     * 是否启用且未删除
     */
    fun isActive(): Boolean = enabled && deletedAt == null
}
