package net.uiam.core.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty

/**
 * 用户统计响应
 *
 * @author UIAM Team
 */
data class UserStatisticsResp(
    /** 总用户数 */
    @field:JsonProperty("total")
    val total: Long = 0,

    /** 启用用户数 */
    @field:JsonProperty("active")
    val active: Long = 0,

    /** 禁用用户数 */
    @field:JsonProperty("suspended")
    val suspended: Long = 0,

    /** 今日新增用户数 */
    @field:JsonProperty("today_new")
    val todayNew: Long = 0,

    /** 本月新增用户数 */
    @field:JsonProperty("month_new")
    val monthNew: Long = 0,

    /** 各租户用户数统计 */
    @field:JsonProperty("tenant_stats")
    val tenantStats: List<TenantUserStats> = emptyList()
) {
    /**
     * 租户用户统计
     */
    data class TenantUserStats(
        /** 租户ID */
        @field:JsonProperty("tenant_id")
        val tenantId: String,

        /** 租户名称 */
        @field:JsonProperty("tenant_name")
        val tenantName: String,

        /** 用户数 */
        @field:JsonProperty("user_count")
        val userCount: Long
    )
}
