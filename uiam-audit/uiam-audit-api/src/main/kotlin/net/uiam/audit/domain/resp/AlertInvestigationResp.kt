package net.uiam.audit.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty

/**
 * 安全告警 LLM 调查摘要响应（risk-alert-investigation P4，只读不落库）。
 *
 * 依据告警元数据 + 登录尝试流水生成"发生了什么 + 处置建议"；处置仍走既有
 * handle 端点，本接口零写入。
 *
 * @author UIAM Team
 * @since 2026-09-10
 */
data class AlertInvestigationResp(
    /** 告警 uuid */
    @field:JsonProperty("alert_id")
    val alertId: String,

    /** 告警类型：brute_force / abnormal_location / account_anomaly / privilege_escalation / ip_blacklist_hit */
    @field:JsonProperty("alert_type")
    val alertType: String,

    /** 严重级别：low / medium / high / critical */
    @field:JsonProperty("severity")
    val severity: String,

    /** 涉事登录标识（可能为 null） */
    @field:JsonProperty("username")
    val username: String? = null,

    /** AI 摘要：发生了什么（客观描述记录，非指控） */
    @field:JsonProperty("summary")
    val summary: String,

    /** 处置建议（最多 5 条，供管理员参考） */
    @field:JsonProperty("recommendations")
    val recommendations: List<String> = emptyList(),

    /** 免责声明：AI 依据系统记录生成，非处置依据 */
    @field:JsonProperty("disclaimer")
    val disclaimer: String,

    /** 生成状态：GENERATED */
    @field:JsonProperty("status")
    val status: String
)
