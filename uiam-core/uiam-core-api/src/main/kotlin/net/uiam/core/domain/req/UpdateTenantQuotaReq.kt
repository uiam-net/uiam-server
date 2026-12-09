package net.uiam.core.domain.req

import io.swagger.v3.oas.annotations.media.Schema
import jakarta.validation.constraints.Min

/**
 * 更新租户配额请求
 *
 * @author UIAM Team
 */
@Schema(description = "更新租户配额请求")
data class UpdateTenantQuotaReq(

    @field:Schema(description = "用户配额", example = "100", requiredMode = Schema.RequiredMode.REQUIRED)
    @field:Min(value = -1, message = "配额必须大于等于-1，-1表示无限制")
    val userQuota: Int,

    @field:Schema(description = "空间配额", example = "50", requiredMode = Schema.RequiredMode.REQUIRED)
    @field:Min(value = -1, message = "配额必须大于等于-1，-1表示无限制")
    val spaceQuota: Int
)
