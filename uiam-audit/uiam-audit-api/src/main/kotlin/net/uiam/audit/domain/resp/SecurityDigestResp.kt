package net.uiam.audit.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty

/**
 * 租户安全摘要响应（security-digest P5，只读不落库）。
 *
 * 确定性计数与 LLM 叙述同屏回传：叙述可被数字校验（可信任设计）。
 *
 * @author UIAM Team
 * @since 2026-09-10
 */
data class SecurityDigestResp(
    /** 实际使用的统计窗口天数（钳制后） */
    @field:JsonProperty("window_days")
    val windowDays: Int,

    /** 生成时间（ISO-8601） */
    @field:JsonProperty("generated_at")
    val generatedAt: String,

    /** LLM 叙事摘要（中文，客观描述统计可见事实） */
    @field:JsonProperty("digest")
    val digest: String,

    /** 需要管理员关注的点（最多 5 条，无则为空） */
    @field:JsonProperty("focus_items")
    val focusItems: List<String> = emptyList(),

    /** 窗口内告警总数 */
    @field:JsonProperty("alerts_total")
    val alertsTotal: Int,

    /** 窗口内未处置（open）告警数 */
    @field:JsonProperty("alerts_open")
    val alertsOpen: Int,

    /** 窗口内失败登录次数（租户内显式归属行） */
    @field:JsonProperty("failed_logins")
    val failedLogins: Int,

    /** 各级别告警数 */
    @field:JsonProperty("alerts_critical")
    val alertsCritical: Int,

    @field:JsonProperty("alerts_high")
    val alertsHigh: Int,

    @field:JsonProperty("alerts_medium")
    val alertsMedium: Int,

    @field:JsonProperty("alerts_low")
    val alertsLow: Int,

    /** 免责声明：AI 依据系统统计生成，数字以 metrics 为准 */
    @field:JsonProperty("disclaimer")
    val disclaimer: String,

    /** 生成状态：GENERATED */
    @field:JsonProperty("status")
    val status: String
)
