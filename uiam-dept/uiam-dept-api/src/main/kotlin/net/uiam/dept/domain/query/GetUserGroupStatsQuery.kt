package net.uiam.dept.domain.query

import io.swagger.v3.oas.annotations.media.Schema

/**
 * 获取用户组统计查询参数
 *
 * @author UIAM Team
 */
@Schema(description = "获取用户组统计查询参数")
data class GetUserGroupStatsQuery(
    @field:Schema(description = "租户ID", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    val tenantId: String? = null
)
