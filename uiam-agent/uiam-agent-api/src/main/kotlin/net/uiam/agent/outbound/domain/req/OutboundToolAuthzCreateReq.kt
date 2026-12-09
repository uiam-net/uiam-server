package net.uiam.agent.outbound.domain.req

import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.Size

data class OutboundToolAuthzCreateReq(
    @field:NotBlank(message = "工具名不能为空")
    @field:Size(max = 128)
    val toolName: String,

    val agentUuid: String? = null,

    @field:NotBlank(message = "主体类型不能为空")
    @field:Size(max = 20)
    val subjectType: String,

    @field:NotBlank(message = "主体 UUID 不能为空")
    val subjectUuid: String,

    @field:NotBlank(message = "策略效果不能为空")
    @field:Size(max = 16)
    val effect: String,

    @field:Size(max = 64)
    val outboundProviderCode: String? = null,

    val status: Int? = 1
)
