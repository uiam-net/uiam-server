package net.uiam.core.statemachine

import net.uiam.core.domain.enums.TenantStatusEnum
import org.springframework.stereotype.Component

/**
 * 租户状态机
 *
 * 管理租户状态的转换规则：
 *
 * 状态转换图：
 * ```
 * ACTIVE (正常) ←→ SUSPENDED (暂停)
 *     ↓              ↓
 *    EXPIRED (过期) ←┘
 * ```
 *
 * 转换规则：
 * - ACTIVE → SUSPENDED: 允许（管理员操作）
 * - SUSPENDED → ACTIVE: 允许（管理员操作）
 * - ACTIVE → EXPIRED: 允许（自动过期检测）
 * - SUSPENDED → EXPIRED: 允许（自动过期检测）
 * - EXPIRED → ACTIVE: 不允许（需先续费更新过期时间）
 * - EXPIRED → SUSPENDED: 不允许（已过期，无需暂停）
 *
 * @author UIAM Team
 * @since 2026-02-04
 */
@Component
class TenantStateMachine {

    /**
     * 状态转换规则
     */
    private val transitionRules = mapOf(
        // ACTIVE 可以转换到 SUSPENDED（管理员暂停）和 EXPIRED（过期）
        TenantStatusEnum.ACTIVE to setOf(
            TenantStatusEnum.SUSPENDED,
            TenantStatusEnum.EXPIRED
        ),
        // SUSPENDED 可以转换到 ACTIVE（管理员激活）和 EXPIRED（过期）
        TenantStatusEnum.SUSPENDED to setOf(
            TenantStatusEnum.ACTIVE,
            TenantStatusEnum.EXPIRED
        ),
        // EXPIRED 不能转换到其他状态（需要先更新过期时间）
        TenantStatusEnum.EXPIRED to emptySet()
    )

    /**
     * 检查是否可以转换到目标状态
     *
     * @param currentStatus 当前状态
     * @param targetStatus 目标状态
     * @return true 如果可以转换
     */
    fun canTransitionTo(currentStatus: TenantStatusEnum, targetStatus: TenantStatusEnum): Boolean {
        // 如果目标状态和当前状态相同，允许
        if (currentStatus == targetStatus) {
            return true
        }

        // 检查是否在允许的转换列表中
        val allowedTransitions = transitionRules[currentStatus] ?: return false
        return targetStatus in allowedTransitions
    }

    /**
     * 获取允许转换到的状态列表
     *
     * @param currentStatus 当前状态
     * @return 允许转换的状态列表
     */
    fun getAllowedTransitions(currentStatus: TenantStatusEnum): Set<TenantStatusEnum> {
        return transitionRules[currentStatus] ?: emptySet()
    }

    /**
     * 执行状态转换
     *
     * @param currentStatus 当前状态
     * @param targetStatus 目标状态
     * @return 转换后的状态
     * @throws IllegalStateException 如果转换不被允许
     */
    fun transitionTo(currentStatus: TenantStatusEnum, targetStatus: TenantStatusEnum): TenantStatusEnum {
        if (!canTransitionTo(currentStatus, targetStatus)) {
            throw IllegalStateException(
                "Cannot transition from $currentStatus to $targetStatus. " +
                        "Allowed transitions: ${getAllowedTransitions(currentStatus)}"
            )
        }

        return targetStatus
    }

    /**
     * 获取状态转换错误消息
     *
     * @param currentStatus 当前状态
     * @param targetStatus 目标状态
     * @return 错误消息
     */
    fun getTransitionErrorMessage(currentStatus: TenantStatusEnum, targetStatus: TenantStatusEnum): String {
        return when {
            currentStatus == TenantStatusEnum.EXPIRED && targetStatus == TenantStatusEnum.ACTIVE -> {
                "租户已过期，无法直接激活。请先更新租户的过期时间后再激活。"
            }

            currentStatus == TenantStatusEnum.EXPIRED && targetStatus == TenantStatusEnum.SUSPENDED -> {
                "租户已过期，无法暂停。"
            }

            else -> {
                "不允许的状态转换: $currentStatus → $targetStatus"
            }
        }
    }

    /**
     * 检查租户是否可以激活
     *
     * @param currentStatus 当前状态
     * @return true 如果可以激活
     */
    fun canActivate(currentStatus: TenantStatusEnum): Boolean {
        return canTransitionTo(currentStatus, TenantStatusEnum.ACTIVE)
    }

    /**
     * 检查租户是否可以暂停
     *
     * @param currentStatus 当前状态
     * @return true 如果可以暂停
     */
    fun canSuspend(currentStatus: TenantStatusEnum): Boolean {
        return canTransitionTo(currentStatus, TenantStatusEnum.SUSPENDED)
    }

    /**
     * 检查租户是否可以标记为过期
     *
     * @param currentStatus 当前状态
     * @return true 如果可以标记为过期
     */
    fun canExpire(currentStatus: TenantStatusEnum): Boolean {
        return canTransitionTo(currentStatus, TenantStatusEnum.EXPIRED)
    }
}
