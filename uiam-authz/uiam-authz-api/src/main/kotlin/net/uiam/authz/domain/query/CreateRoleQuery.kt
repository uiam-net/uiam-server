package net.uiam.authz.domain.query

import io.swagger.v3.oas.annotations.media.Schema

/**
 * 创建角色查询参数
 *
 * @author UIAM Team
 */
@Schema(description = "创建角色查询参数")
data class CreateRoleQuery(

    @field:Schema(description = "目标租户 uuid（仅系统管理员生效；缺省时角色归属当前租户）")
    val tenantUuid: String?
)
