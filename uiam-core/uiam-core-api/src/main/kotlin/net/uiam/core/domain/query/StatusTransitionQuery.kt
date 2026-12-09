package net.uiam.core.domain.query

import io.swagger.v3.oas.annotations.media.Schema

/**
 * 检查状态转换查询参数
 *
 * @author UIAM Team
 */
@Schema(description = "检查状态转换查询参数")
data class StatusTransitionQuery(

    @field:Schema(description = "目标状态", example = "ACTIVE", requiredMode = Schema.RequiredMode.REQUIRED)
    val targetStatus: String
)
