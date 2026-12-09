package net.uiam.authn.domain.query

import com.fasterxml.jackson.annotation.JsonProperty
import io.swagger.v3.oas.annotations.media.Schema

/**
 * 注册设备查询参数
 *
 * @author UIAM Team
 */
@Schema(description = "注册设备查询参数")
data class DeviceRegisterQuery(
    @field:JsonProperty("user_id")
    @field:Schema(description = "用户ID", requiredMode = Schema.RequiredMode.REQUIRED)
    val userId: String
)
