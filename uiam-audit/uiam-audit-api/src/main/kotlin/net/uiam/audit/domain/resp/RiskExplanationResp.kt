package net.uiam.audit.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty

/**
 * 成员风险解释响应（employee-risk-profiling P16，只读不落库）。
 *
 * "ML/规则打分、LLM 解释"分工：分数由确定性规则引擎产出，本接口把
 * 信号/标签/告警装配为可读解释。LLM 未配置时走纯模板，[source] 区分来源。
 *
 * @author UIAM Team
 * @since 2026-09-11
 */
data class RiskExplanationResp(
    /** 成员 membership uuid */
    @field:JsonProperty("member_id")
    val memberId: String,

    /** 用户名快照 */
    @field:JsonProperty("username")
    val username: String? = null,

    /** 风险等级：LOW/MEDIUM/HIGH/CRITICAL */
    @field:JsonProperty("risk_level")
    val riskLevel: String,

    /** 当前风险分（0-100） */
    @field:JsonProperty("current_score")
    val currentScore: Int,

    /** 解释摘要：这个成员为什么是当前风险等级（客观描述记录，非指控） */
    @field:JsonProperty("summary")
    val summary: String,

    /** 解释因子（信号 + 标签展开） */
    @field:JsonProperty("factors")
    val factors: List<Factor> = emptyList(),

    /** 处置建议（最多 5 条，供管理员参考） */
    @field:JsonProperty("recommendations")
    val recommendations: List<String> = emptyList(),

    /** 解释来源：LLM / TEMPLATE */
    @field:JsonProperty("source")
    val source: String,

    /** 免责声明：AI 依据系统记录生成，非处置依据 */
    @field:JsonProperty("disclaimer")
    val disclaimer: String
) {
    /**
     * 单条解释因子。
     *
     * @param code 因子代码（信号代码或标签代码）
     * @param label 因子中文名
     * @param detail 因子明细
     */
    data class Factor(
        @field:JsonProperty("code")
        val code: String,

        @field:JsonProperty("label")
        val label: String,

        @field:JsonProperty("detail")
        val detail: String? = null
    )
}
