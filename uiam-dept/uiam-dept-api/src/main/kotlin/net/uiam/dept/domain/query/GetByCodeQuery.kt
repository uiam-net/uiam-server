package net.uiam.dept.domain.query

import io.swagger.v3.oas.annotations.media.Schema

/**
 * 根据代码查询组织查询参数
 *
 * @author UIAM Team
 */
@Schema(description = "根据代码查询组织查询参数")
data class GetByCodeQuery(

    @field:Schema(description = "租户ID", requiredMode = Schema.RequiredMode.REQUIRED)
    val tenantId: String,

    @field:Schema(description = "组织代码", requiredMode = Schema.RequiredMode.REQUIRED)
    val code: String
)
