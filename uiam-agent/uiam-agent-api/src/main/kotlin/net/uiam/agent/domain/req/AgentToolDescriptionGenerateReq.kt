package net.uiam.agent.domain.req

import com.fasterxml.jackson.annotation.JsonProperty
import jakarta.validation.constraints.Max
import jakarta.validation.constraints.Min

/** AI 生成 MCP 工具描述的请求（生成只读，不落库；应用走既有 PUT /admv1/agent-tools/{id}） */
data class AgentToolDescriptionGenerateReq(
    /** 单次生成上限（同步接口有界，防长请求） */
    @field:Min(value = 1, message = "max_count 最小为 1")
    @field:Max(value = 200, message = "max_count 最大为 200")
    @field:JsonProperty("max_count")
    val maxCount: Int = 50
)
