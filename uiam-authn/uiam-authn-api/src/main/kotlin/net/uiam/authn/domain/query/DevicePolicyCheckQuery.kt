package net.uiam.authn.domain.query

import com.fasterxml.jackson.annotation.JsonProperty
import io.swagger.v3.oas.annotations.media.Schema

/**
 * 检查设备策略查询参数
 *
 * @author UIAM Team
 */
@Schema(description = "检查设备策略查询参数")
data class DevicePolicyCheckQuery(
    @field:JsonProperty("user_id")
    @field:Schema(description = "用户ID", requiredMode = Schema.RequiredMode.REQUIRED)
    val userId: String,

    @field:JsonProperty("device_type")
    @field:Schema(description = "设备类型", requiredMode = Schema.RequiredMode.REQUIRED)
    val deviceType: String
)
