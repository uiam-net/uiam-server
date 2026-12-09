package net.uiam.core.statemachine

import net.uiam.core.domain.enums.SpaceStatusEnum
import org.springframework.stereotype.Component

/**
 * 空间状态机
 *
 * 管理空间状态的转换规则：
 *
 * 状态转换图：
 * ```
 * ACTIVE (正常) ←→ SUSPENDED (暂停)
 *     ↓              ↓
 *    DISABLED (禁用) ←┘
 * ```
 *
 * 转换规则：
 * - ACTIVE → SUSPENDED: 允许（管理员操作）
 * - SUSPENDED → ACTIVE: 允许（管理员操作）
 * - ACTIVE → DISABLED: 允许（禁用操作）
 * - SUSPENDED → DISABLED: 允许（禁用操作）
 * - DISABLED → ACTIVE: 允许（重新启用）
 * - DISABLED → SUSPENDED: 允许（先暂停后禁用）
 *
 * @author UIAM Team
 * @since 2026-02-04
 */
@Component
class SpaceStateMachine {

    /**
     * 状态转换规则
     */
    private val transitionRules = mapOf(
        // ACTIVE 可以转换到 SUSPENDED（管理员暂停）和 DISABLED（禁用）
        SpaceStatusEnum.ACTIVE to setOf(
            SpaceStatusEnum.SUSPENDED,
            SpaceStatusEnum.DISABLED
        ),
        // SUSPENDED 可以转换到 ACTIVE（管理员激活）和 DISABLED（禁用）
        SpaceStatusEnum.SUSPENDED to setOf(
            SpaceStatusEnum.ACTIVE,
            SpaceStatusEnum.DISABLED
        ),
        // DISABLED 可以转换到 ACTIVE（重新启用）和 SUSPENDED
        SpaceStatusEnum.DISABLED to setOf(
            SpaceStatusEnum.ACTIVE,
            SpaceStatusEnum.SUSPENDED
        )
    )

    /**
     * 检查是否可以转换到目标状态
     *
     * @param currentStatus 当前状态
     * @param targetStatus 目标状态
     * @return true 如果可以转换
     */
    fun canTransitionTo(currentStatus: SpaceStatusEnum, targetStatus: SpaceStatusEnum): Boolean {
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
    fun getAllowedTransitions(currentStatus: SpaceStatusEnum): Set<SpaceStatusEnum> {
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
    fun transitionTo(currentStatus: SpaceStatusEnum, targetStatus: SpaceStatusEnum): SpaceStatusEnum {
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
    fun getTransitionErrorMessage(currentStatus: SpaceStatusEnum, targetStatus: SpaceStatusEnum): String {
        return when {
            SpaceStatusEnum.ACTIVE == currentStatus && SpaceStatusEnum.DISABLED != targetStatus && SpaceStatusEnum.SUSPENDED != targetStatus -> {
                "不允许的状态转换: $currentStatus → $targetStatus"
            }

            SpaceStatusEnum.SUSPENDED == currentStatus && SpaceStatusEnum.ACTIVE != targetStatus && SpaceStatusEnum.DISABLED != targetStatus -> {
                "不允许的状态转换: $currentStatus → $targetStatus"
            }

            SpaceStatusEnum.DISABLED == currentStatus && SpaceStatusEnum.ACTIVE != targetStatus && SpaceStatusEnum.SUSPENDED != targetStatus -> {
                "不允许的状态转换: $currentStatus → $targetStatus"
            }

            else -> {
                "不允许的状态转换: $currentStatus → $targetStatus"
            }
        }
    }

    /**
     * 检查空间是否可以激活
     *
     * @param currentStatus 当前状态
     * @return true 如果可以激活
     */
    fun canActivate(currentStatus: SpaceStatusEnum): Boolean {
        return canTransitionTo(currentStatus, SpaceStatusEnum.ACTIVE)
    }

    /**
     * 检查空间是否可以暂停
     *
     * @param currentStatus 当前状态
     * @return true 如果可以暂停
     */
    fun canSuspend(currentStatus: SpaceStatusEnum): Boolean {
        return canTransitionTo(currentStatus, SpaceStatusEnum.SUSPENDED)
    }

    /**
     * 检查空间是否可以禁用
     *
     * @param currentStatus 当前状态
     * @return true 如果可以禁用
     */
    fun canDisable(currentStatus: SpaceStatusEnum): Boolean {
        return canTransitionTo(currentStatus, SpaceStatusEnum.DISABLED)
    }
}
