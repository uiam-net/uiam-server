package net.uiam.authz.domain.entity

import net.uiam.authz.domain.enums.PolicyEffectEnum
import java.io.Serializable
import java.time.LocalDateTime

/**
 * ABAC 属性策略实体（多模型权限系统）
 *
 * 一行 = 一条基于属性的授权策略：在（租户/空间）作用域内，对匹配 [action] 与
 * [resourceType] 的请求，若 [condition]（SpEL，null=恒真）成立则给出 [effect]。
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
data class AbacPolicyEntity(

    var id: Long? = null,
    var uuid: String? = null,
    /** 租户ID */
    var tenantId: Long? = null,
    /** 空间ID（null=租户全局策略） */
    var spaceId: Long? = null,
    /** 策略名（space 内唯一） */
    var name: String? = null,
    /** 策略描述 */
    var description: String? = null,
    /** 效果：PERMIT / DENY（存储大写字符串） */
    var effect: String = "PERMIT",
    /** 动作/权限码，支持尾部 * 通配 */
    var action: String? = null,
    /** 资源类型（null=任意） */
    var resourceType: String? = null,
    /** SpEL 条件表达式（null=恒真） */
    var condition: String? = null,
    /** 是否启用 */
    var enabled: Boolean = true,
    var createdBy: Long? = null,
    var updatedBy: Long? = null,
    var deletedBy: Long? = null,
    var createdAt: LocalDateTime? = null,
    var updatedAt: LocalDateTime? = null,
    var deletedAt: LocalDateTime? = null,
) : Serializable {

    /**
     * 是否拒绝型策略（deny-override 组合的关键标记）
     */
    fun isDeny(): Boolean = effect == PolicyEffectEnum.DENY.name

    /**
     * 效果枚举视图
     */
    fun effectEnum(): PolicyEffectEnum? = PolicyEffectEnum.fromString(effect)

    /**
     * 是否启用且未删除
     */
    fun isActive(): Boolean = enabled && deletedAt == null
}
