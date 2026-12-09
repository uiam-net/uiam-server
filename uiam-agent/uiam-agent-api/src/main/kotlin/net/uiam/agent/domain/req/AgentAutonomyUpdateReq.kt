package net.uiam.agent.domain.req

import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.Size

/**
 * 调整数字员工自主度等级请求（PUT /admv1/agents/{uuid}/autonomy）
 */
data class AgentAutonomyUpdateReq(
    @field:NotBlank(message = "自主度等级不能为空")
    @field:Size(max = 24, message = "自主度等级长度不能超过24个字符")
    val autonomyLevel: String,

    @field:Size(max = 500, message = "调整原因长度不能超过500个字符")
    val reason: String? = null
)
