package net.uiam.authn.domain.req

import jakarta.validation.constraints.NotBlank

/**
 * 切换当前租户/空间上下文请求。
 *
 * 租户/空间一律用 uuid 定位（服务端解析为内部 id）。
 *
 * @author UIAM Team
 */
data class SwitchContextReq(
    @field:NotBlank(message = "tenantId 不能为空")
    val tenantId: String,

    @field:NotBlank(message = "spaceId 不能为空")
    val spaceId: String,
)
