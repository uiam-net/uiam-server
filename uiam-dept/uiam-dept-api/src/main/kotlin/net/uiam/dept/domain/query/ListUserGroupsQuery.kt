package net.uiam.dept.domain.query

import io.swagger.v3.oas.annotations.media.Schema

/**
 * 查询用户组列表查询参数
 *
 * @author UIAM Team
 */
@Schema(description = "查询用户组列表查询参数")
data class ListUserGroupsQuery(

    @field:Schema(description = "页码", example = "1", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    val pageNum: Long? = null,

    @field:Schema(description = "每页大小", example = "20", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    val pageSize: Long? = null,

    @field:Schema(description = "关键词", example = "开发组", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    val keyword: String? = null,

    @field:Schema(description = "租户ID", example = "", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    val tenantId: String? = null
)
