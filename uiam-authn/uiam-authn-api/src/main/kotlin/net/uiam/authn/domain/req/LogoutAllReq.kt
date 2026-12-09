package net.uiam.authn.domain.req

import io.swagger.v3.oas.annotations.media.Schema

/**
 * 登出所有设备请求
 *
 * @author UIAM Team
 */
@Schema(description = "登出所有设备请求")
data class LogoutAllReq(

    @field:Schema(description = "用户ID（可选，不传则登出当前用户）", example = "", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    val userId: String? = null
)
