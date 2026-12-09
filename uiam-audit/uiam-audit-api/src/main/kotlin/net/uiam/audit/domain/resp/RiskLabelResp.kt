package net.uiam.audit.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty
import tools.jackson.databind.JsonNode
import java.time.OffsetDateTime

/**
 * 成员风险标签响应（employee-risk-profiling P16）。
 *
 * @author UIAM Team
 * @since 2026-09-11
 */
data class RiskLabelResp(
    /** 标签 uuid（对外唯一标识） */
    @field:JsonProperty("id")
    val id: String,

    /** 成员 membership uuid */
    @field:JsonProperty("member_id")
    val memberId: String,

    /** 用户名快照 */
    @field:JsonProperty("username")
    val username: String? = null,

    /** 标签代码（MemberRiskLabelEnum code，如 DEPARTING） */
    @field:JsonProperty("label_code")
    val labelCode: String,

    /** 标签描述（枚举中文释义） */
    @field:JsonProperty("label_description")
    val labelDescription: String? = null,

    /** 来源：RULE-规则自动 / MANUAL-人工 */
    @field:JsonProperty("source")
    val source: String,

    /** 挂标原因（人可读） */
    @field:JsonProperty("reason")
    val reason: String? = null,

    /** 证据快照（命中信号/权限组合等） */
    @field:JsonProperty("evidence")
    val evidence: JsonNode? = null,

    /** 是否生效 */
    @field:JsonProperty("active")
    val active: Boolean,

    @field:JsonProperty("raised_at")
    val raisedAt: OffsetDateTime? = null,

    @field:JsonProperty("cleared_at")
    val clearedAt: OffsetDateTime? = null,

    @field:JsonProperty("expires_at")
    val expiresAt: OffsetDateTime? = null,

    @field:JsonProperty("created_at")
    val createdAt: OffsetDateTime? = null
)
