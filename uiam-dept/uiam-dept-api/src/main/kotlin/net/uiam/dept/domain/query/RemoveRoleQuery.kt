package net.uiam.dept.domain.query

import io.swagger.v3.oas.annotations.media.Schema

/**
 * 移除角色查询参数
 *
 * @author UIAM Team
 */
@Schema(description = "移除角色查询参数")
data class RemoveRoleQuery(
    @field:Schema(description = "空间ID", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    val spaceId: String? = null
)
