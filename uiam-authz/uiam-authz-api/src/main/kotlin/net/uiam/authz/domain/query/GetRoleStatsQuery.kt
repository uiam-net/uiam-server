package net.uiam.authz.domain.query

import io.swagger.v3.oas.annotations.media.Schema

/**
 * 获取角色统计查询参数
 *
 * @author UIAM Team
 */
@Schema(description = "获取角色统计查询参数")
data class GetRoleStatsQuery(

    @field:Schema(description = "租户ID（可选）", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    val tenantId: String? = null
)
