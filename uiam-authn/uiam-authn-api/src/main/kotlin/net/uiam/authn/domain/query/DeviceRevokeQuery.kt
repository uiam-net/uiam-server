package net.uiam.authn.domain.query

import io.swagger.v3.oas.annotations.media.Schema

/**
 * 吊销设备查询参数
 *
 * @author UIAM Team
 */
@Schema(description = "吊销设备查询参数")
data class DeviceRevokeQuery(
    @field:Schema(description = "用户ID", requiredMode = Schema.RequiredMode.REQUIRED)
    val userId: String,

    @field:Schema(description = "吊销原因", example = "user_manual", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    val reason: String = "user_manual"
)
