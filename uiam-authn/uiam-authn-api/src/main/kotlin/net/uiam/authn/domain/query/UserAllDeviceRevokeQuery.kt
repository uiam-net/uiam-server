package net.uiam.authn.domain.query

import io.swagger.v3.oas.annotations.media.Schema

/**
 * 吊销用户所有设备查询参数
 *
 * @author UIAM Team
 */
@Schema(description = "吊销用户所有设备查询参数")
data class UserAllDeviceRevokeQuery(
    @field:Schema(description = "吊销原因", example = "admin_force", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    val reason: String = "admin_force"
)
