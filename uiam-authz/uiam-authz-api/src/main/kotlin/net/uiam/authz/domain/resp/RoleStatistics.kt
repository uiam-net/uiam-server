package net.uiam.authz.domain.resp

import net.uiam.authz.domain.enums.RoleTypeEnum

/**
 * 角色统计DTO
 *
 * @author UIAM Team
 * @since 1.0.0
 */
data class RoleStatistics(
    /**
     * 角色总数
     */
    var total: Int = 0,

    /**
     * 按类型统计
     */
    var byType: Map<RoleTypeEnum, Int> = emptyMap(),

    /**
     * 内置角色数量
     */
    var builtinCount: Int = 0,

    /**
     * 自定义角色数量
     */
    var customCount: Int = 0,

    /**
     * 启用的角色数量
     */
    var activeCount: Int = 0,

    /**
     * 禁用的角色数量
     */
    var disabledCount: Int = 0,

    /**
     * 总用户数（拥有角色的用户数）
     */
    var totalUsers: Int = 0,

    /**
     * 角色用户分布（每个角色有多少用户）
     */
    var userDistribution: Map<String, Int> = emptyMap()
) {
    override fun toString(): String {
        return "RoleStatistics(total=$total, builtin=$builtinCount, custom=$customCount, users=$totalUsers)"
    }
}
