package net.uiam.dept.domain.query

import io.swagger.v3.oas.annotations.media.Schema

/**
 * 移动到目标之前查询参数
 *
 * @author UIAM Team
 */
@Schema(description = "移动到目标之前查询参数")
data class MoveBeforeQuery(

    @field:Schema(description = "目标组织 uuid", requiredMode = Schema.RequiredMode.REQUIRED)
    val targetId: String
)
