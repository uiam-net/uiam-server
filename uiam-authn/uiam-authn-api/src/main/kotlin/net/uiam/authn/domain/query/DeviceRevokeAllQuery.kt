package net.uiam.authn.domain.query

import io.swagger.v3.oas.annotations.media.Schema

/**
 * 吊销所有设备查询参数
 *
 * @author UIAM Team
 */
@Schema(description = "吊销所有设备查询参数")
data class DeviceRevokeAllQuery(
    @field:Schema(description = "吊销原因", example = "user_manual", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    val reason: String = "user_manual"
)
