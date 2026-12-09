package net.uiam.agent.domain.req

import jakarta.validation.constraints.Max
import jakarta.validation.constraints.Min

/**
 * Agent 凭据双密钥轮换请求（可选，不传则默认 48 小时宽限期）
 */
data class AgentRotateCredentialsReq(
    @field:Min(1, message = "宽限期最小为1小时")
    @field:Max(168, message = "宽限期最大为168小时")
    val gracePeriodHours: Long? = null
)
