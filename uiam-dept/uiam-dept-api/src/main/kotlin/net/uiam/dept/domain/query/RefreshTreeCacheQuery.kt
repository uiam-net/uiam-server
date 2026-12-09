package net.uiam.dept.domain.query

import io.swagger.v3.oas.annotations.media.Schema

/**
 * 刷新组织树缓存查询参数
 *
 * @author UIAM Team
 */
@Schema(description = "刷新组织树缓存查询参数")
data class RefreshTreeCacheQuery(

    @field:Schema(description = "租户ID", requiredMode = Schema.RequiredMode.REQUIRED)
    val tenantId: String
)
