package net.uiam.audit.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty
import java.time.OffsetDateTime

/**
 * 成员风险画像响应（employee-risk-profiling P16）。
 *
 * UUID-only 契约：成员用 memberId（membership uuid）+ username 快照标识，
 * 不出现雪花 Long id。
 *
 * @author UIAM Team
 * @since 2026-09-11
 */
data class RiskProfileResp(
    /** 画像 uuid（对外唯一标识） */
    @field:JsonProperty("id")
    val id: String,

    /** 成员 membership uuid */
    @field:JsonProperty("member_id")
    val memberId: String,

    /** 用户名快照 */
    @field:JsonProperty("username")
    val username: String? = null,

    /** 成员显示名（实时解析，可能为 null） */
    @field:JsonProperty("display_name")
    val displayName: String? = null,

    /** 当前风险分（0-100） */
    @field:JsonProperty("current_score")
    val currentScore: Int,

    /** 风险等级：LOW/MEDIUM/HIGH/CRITICAL */
    @field:JsonProperty("risk_level")
    val riskLevel: String,

    /** 命中信号明细 */
    @field:JsonProperty("signals")
    val signals: List<SignalFactor> = emptyList(),

    /** 当前生效的风险标签 */
    @field:JsonProperty("labels")
    val labels: List<RiskLabelResp> = emptyList(),

    @field:JsonProperty("last_event_at")
    val lastEventAt: OffsetDateTime? = null,

    @field:JsonProperty("computed_at")
    val computedAt: OffsetDateTime? = null,

    @field:JsonProperty("created_at")
    val createdAt: OffsetDateTime? = null,

    @field:JsonProperty("updated_at")
    val updatedAt: OffsetDateTime? = null
) {
    /**
     * 单条风险信号。
     *
     * @param code 信号代码（如 NEW_IP / OFF_HOURS_ACCESS）
     * @param weight 权重分
     * @param raisedAt 信号产生时间（引擎按 TTL 自动衰减）
     */
    data class SignalFactor(
        @field:JsonProperty("code")
        val code: String,

        @field:JsonProperty("weight")
        val weight: Int,

        @field:JsonProperty("detail")
        val detail: String? = null,

        @field:JsonProperty("raised_at")
        val raisedAt: OffsetDateTime? = null
    )
}
