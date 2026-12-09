package net.uiam.core.domain.resp

/**
 * 租户配额使用情况
 *
 * @author UIAM Team
 */
data class TenantQuotaUsageResp(
    /** 租户ID */
    val tenantId: String,

    /** 租户代码 */
    val tenantCode: String,

    /** 租户名称 */
    val tenantName: String,

    // 用户配额
    /** 用户总配额（-1表示无限制） */
    val userQuota: Int,

    /** 当前用户数 */
    val userCount: Int,

    /** 用户剩余配额（-1表示无限制） */
    val userRemaining: Int,

    /** 用户使用百分比 */
    val userUsagePercentage: Float,

    // 空间配额
    /** 空间总配额（-1表示无限制） */
    val spaceQuota: Int,

    /** 当前空间数 */
    val spaceCount: Int,

    /** 空间剩余配额（-1表示无限制） */
    val spaceRemaining: Int,

    /** 空间使用百分比 */
    val spaceUsagePercentage: Float
)
