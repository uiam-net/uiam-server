package net.uiam.audit.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty

/**
 * 用户行为活动基线解读响应（activity-digest P14，只读不落库）。
 *
 * 当前窗口 vs 基线窗口的确定性对比统计与 LLM 解读同屏回传：
 * 叙述可被数字校验（可信任设计）。基线是用户自身历史，非人群画像。
 *
 * @author UIAM Team
 * @since 2026-09-10
 */
data class UserActivityDigestResp(
    /** 成员 uuid */
    @field:JsonProperty("user_id")
    val userId: String,

    /** 用户名（审计行 actorName） */
    @field:JsonProperty("username")
    val username: String?,

    /** 显示名 */
    @field:JsonProperty("display_name")
    val displayName: String?,

    /** 基线窗口天数（钳制后） */
    @field:JsonProperty("baseline_days")
    val baselineDays: Int,

    /** 当前窗口天数（钳制后） */
    @field:JsonProperty("current_days")
    val currentDays: Int,

    /** 基线窗口统计 */
    @field:JsonProperty("baseline")
    val baseline: WindowStats,

    /** 当前窗口统计 */
    @field:JsonProperty("current")
    val current: WindowStats,

    /** 当前窗口实际聚合行数（上限 1000） */
    @field:JsonProperty("current_considered")
    val currentConsidered: Int,

    /** 当前窗口总数超上限 */
    @field:JsonProperty("current_truncated")
    val currentTruncated: Boolean,

    /** 基线窗口实际聚合行数（上限 1000） */
    @field:JsonProperty("baseline_considered")
    val baselineConsidered: Int,

    /** 基线窗口总数超上限 */
    @field:JsonProperty("baseline_truncated")
    val baselineTruncated: Boolean,

    /** LLM 行为对比解读（中文，只引用给定事实） */
    @field:JsonProperty("findings")
    val findings: String,

    /** 需要管理员关注的点（最多 5 条） */
    @field:JsonProperty("risk_items")
    val riskItems: List<String> = emptyList(),

    /** 免责声明 */
    @field:JsonProperty("disclaimer")
    val disclaimer: String,

    /** 状态：GENERATED */
    @field:JsonProperty("status")
    val status: String
) {
    /**
     * 单窗口行为统计（全部确定性计算）
     */
    data class WindowStats(
        /** 窗口内审计行为总数 */
        @field:JsonProperty("total_actions")
        val totalActions: Long,

        /** 成功操作数 */
        @field:JsonProperty("success_count")
        val successCount: Int,

        /** 失败操作数 */
        @field:JsonProperty("failure_count")
        val failureCount: Int,

        /** 失败率（0-1，considered 行内；无行为时为 null） */
        @field:JsonProperty("failure_rate")
        val failureRate: Double?,

        /** 触碰过的不同模块数 */
        @field:JsonProperty("distinct_modules")
        val distinctModules: Int,

        /** 使用的不同来源 IP 数 */
        @field:JsonProperty("distinct_ips")
        val distinctIps: Int,

        /** 深夜时段（22:00-06:00）操作数 */
        @field:JsonProperty("off_hours_count")
        val offHoursCount: Int,

        /** 高频操作（top ≤5） */
        @field:JsonProperty("top_actions")
        val topActions: List<ActionCount> = emptyList(),

        /** 高频模块（top ≤5） */
        @field:JsonProperty("top_modules")
        val topModules: List<ModuleCount> = emptyList()
    )

    /** 操作计数 */
    data class ActionCount(
        @field:JsonProperty("action")
        val action: String,

        @field:JsonProperty("count")
        val count: Int
    )

    /** 模块计数 */
    data class ModuleCount(
        @field:JsonProperty("module")
        val module: String,

        @field:JsonProperty("count")
        val count: Int
    )
}
