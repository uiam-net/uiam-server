package net.uiam.authn.domain.query

import io.swagger.v3.oas.annotations.media.Schema

/**
 * 清理空闲设备查询参数
 *
 * @author UIAM Team
 */
@Schema(description = "清理空闲设备查询参数")
data class IdleDeviceCleanQuery(
    @field:Schema(description = "空闲天数", example = "30", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    val idleDays: Int = 30
)
