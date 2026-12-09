package net.uiam.authn.domain.query

import io.swagger.v3.oas.annotations.media.Schema

/**
 * 获取设备策略详情查询参数
 *
 * @author UIAM Team
 */
@Schema(description = "获取设备策略详情查询参数")
data class DevicePolicyGetQuery(
    @field:Schema(description = "租户ID", requiredMode = Schema.RequiredMode.REQUIRED)
    val tenantId: String
)
