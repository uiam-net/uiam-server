package net.uiam.authz.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty
import java.io.Serializable

/**
 * 权限使用汇总（permission-usage-analysis S5）。
 *
 * @author UIAM Team
 * @since 2026-09-13
 */
data class PermissionUsageSummaryResp(

    /** 观察窗口天数 */
    @field:JsonProperty("window_days")
    val windowDays: Int = 30,

    /** 参与分析的绑定权限总数 */
    @field:JsonProperty("bound_permission_count")
    val boundPermissionCount: Int = 0,

    /** 窗口内活跃权限数 */
    @field:JsonProperty("active_count")
    val activeCount: Int = 0,

    /** 休眠权限数（有历史使用，窗口外） */
    @field:JsonProperty("dormant_count")
    val dormantCount: Int = 0,

    /** 从未使用权限数 */
    @field:JsonProperty("never_used_count")
    val neverUsedCount: Int = 0,

    /** 未归因端点数（有使用流量但不匹配任何绑定权限的 method+path 组合） */
    @field:JsonProperty("unattributed_endpoint_count")
    val unattributedEndpointCount: Int = 0,
) : Serializable
