package net.uiam.dept.domain.resp

import net.uiam.dept.domain.enums.OrganizationTypeEnum

/**
 * 组织统计DTO
 *
 * @author UIAM Team
 * @since 1.0.0
 */
class OrganizationStatistics {
    /**
     * 组织总数
     */
    var total: Int = 0

    /**
     * 按类型统计
     */
    var byType: Map<OrganizationTypeEnum, Int> = emptyMap()

    /**
     * 最大层级深度
     */
    var maxLevel: Int = 0

    /**
     * 组织总用户数
     */
    var totalUsers: Int = 0

    /**
     * 启用的组织数
     */
    var activeCount: Int = 0

    /**
     * 禁用的组织数
     */
    var disabledCount: Int = 0

    /**
     * 根组织（公司）数量
     */
    var rootCount: Int = 0

    /**
     * 叶子节点数量
     */
    var leafCount: Int = 0

    /**
     * 平均每个组织的用户数
     */
    var avgUsersPerOrg: Double = 0.0

    override fun toString(): String {
        return "OrganizationStatistics(total=$total, maxLevel=$maxLevel, totalUsers=$totalUsers, activeCount=$activeCount)"
    }
}
