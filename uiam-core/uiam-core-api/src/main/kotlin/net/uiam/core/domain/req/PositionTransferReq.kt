package net.uiam.core.domain.req

import jakarta.validation.constraints.NotBlank

/**
 * 岗位账号转移请求
 *
 * @author UIAM Team
 * @since 2026-04-21
 */
data class PositionTransferReq(
    @field:NotBlank(message = "目标 Identity UUID 不能为空")
    val toIdentityId: String,

    val transferReason: String? = null
)
