package net.uiam.core.domain.req

import jakarta.validation.constraints.NotBlank

/**
 * 创建岗位账号请求
 *
 * @author UIAM Team
 * @since 2026-04-21
 */
data class PositionAccountCreateReq(
    @field:NotBlank(message = "用户名不能为空")
    val username: String,

    @field:NotBlank(message = "岗位名称不能为空")
    val positionName: String,

    val positionCode: String? = null,
    val displayName: String? = null,

    @field:NotBlank(message = "持有人 Identity UUID 不能为空")
    val identityId: String,

    val password: String? = null
)
