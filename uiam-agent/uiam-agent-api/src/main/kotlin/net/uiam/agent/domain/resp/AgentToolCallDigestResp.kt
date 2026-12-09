package net.uiam.agent.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty

/**
 * Agent 工具调用轨迹解读响应（agent-toolcall-digest P10，只读不落库）。
 *
 * 确定性聚合（计数/top 工具/最近调用）与 LLM 治理叙事同屏回传：
 * 叙述可被数字校验（可信任设计）。
 *
 * @author UIAM Team
 * @since 2026-09-10
 */
data class AgentToolCallDigestResp(
    /** Agent uuid */
    @field:JsonProperty("agent_id")
    val agentId: String,

    /** Agent 展示名 */
    @field:JsonProperty("agent_name")
    val agentName: String,

    /** OAuth clientId（审计行 actorName） */
    @field:JsonProperty("client_id")
    val clientId: String,

    /** 实际使用的统计窗口天数（钳制后） */
    @field:JsonProperty("window_days")
    val windowDays: Int,

    /** 窗口内工具调用总数（分页 total，可超 considered 上限） */
    @field:JsonProperty("total_calls")
    val totalCalls: Long,

    /** 实际拉取并聚合的行数（上限 200） */
    @field:JsonProperty("considered_count")
    val consideredCount: Int,

    /** total 超 considered 上限（聚合不完整） */
    @field:JsonProperty("truncated")
    val truncated: Boolean,

    /** 成功调用数（considered 行内） */
    @field:JsonProperty("success_count")
    val successCount: Int,

    /** 失败调用数（considered 行内） */
    @field:JsonProperty("failure_count")
    val failureCount: Int,

    /** 调用最多的工具（top ≤10） */
    @field:JsonProperty("top_tools")
    val topTools: List<ToolCount> = emptyList(),

    /** 最近调用（≤10 条，新→旧） */
    @field:JsonProperty("recent_calls")
    val recentCalls: List<ToolCallBrief> = emptyList(),

    /** LLM 治理摘要（中文，只引用给定事实） */
    @field:JsonProperty("digest")
    val digest: String,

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
    /** 工具调用计数 */
    data class ToolCount(
        @field:JsonProperty("tool")
        val tool: String,

        @field:JsonProperty("count")
        val count: Int
    )

    /** 最近调用 Brief */
    data class ToolCallBrief(
        /** 工具名 */
        @field:JsonProperty("tool")
        val tool: String,

        /** 结果：SUCCESS/FAILURE */
        @field:JsonProperty("result")
        val result: String? = null,

        /** 失败原因 */
        @field:JsonProperty("error_message")
        val errorMessage: String? = null,

        /** 发生时间（ISO-8601） */
        @field:JsonProperty("occurred_at")
        val occurredAt: String? = null,

        /** 耗时毫秒 */
        @field:JsonProperty("duration_ms")
        val durationMs: Long? = null
    )
}
