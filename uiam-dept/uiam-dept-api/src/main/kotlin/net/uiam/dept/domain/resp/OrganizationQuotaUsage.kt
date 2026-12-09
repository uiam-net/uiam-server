package net.uiam.dept.domain.resp

/**
 * 组织配额使用情况DTO
 *
 * @author UIAM Team
 * @since 1.0.0
 */
class OrganizationQuotaUsage {
    /**
     * 组织ID
     */
    var orgId: String? = null

    /**
     * 组织名称
     */
    var orgName: String? = null

    /**
     * 用户配额
     */
    var quotaMaxUsers: Int = 0

    /**
     * 当前用户数
     */
    var currentUsers: Int = 0

    /**
     * 用户配额使用率（0-100）
     */
    var usersUsagePercent: Double = 0.0

    /**
     * 是否超过用户配额
     */
    var isUsersExceeded: Boolean = false

    /**
     * 部门配额
     */
    var quotaMaxDepts: Int = 0

    /**
     * 当前部门数
     */
    var currentDepts: Int = 0

    /**
     * 部门配额使用率（0-100）
     */
    var deptsUsagePercent: Double = 0.0

    /**
     * 是否超过部门配额
     */
    var isDeptsExceeded: Boolean = false

    /**
     * 总体是否超过配额
     */
    var isExceeded: Boolean = false
        get() = isUsersExceeded || isDeptsExceeded

    override fun toString(): String {
        return "OrganizationQuotaUsage(orgName=$orgName, users=$currentUsers/$quotaMaxUsers, depts=$currentDepts/$quotaMaxDepts, isExceeded=$isExceeded)"
    }
}
