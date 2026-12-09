package net.uiam.dept.domain.query

import io.swagger.v3.oas.annotations.media.Schema

/**
 * 移动到目标之后查询参数
 *
 * @author UIAM Team
 */
@Schema(description = "移动到目标之后查询参数")
data class MoveAfterQuery(

    @field:Schema(description = "目标组织 uuid", requiredMode = Schema.RequiredMode.REQUIRED)
    val targetId: String
)
