package net.uiam.core.domain.resp

import io.swagger.v3.oas.annotations.media.Schema

/**
 * 配额使用情况响应
 *
 * @author UIAM Team
 */
@Schema(description = "配额使用情况")
data class QuotaUsageResp(
    @field:Schema(description = "租户 uuid")
    val tenantId: String,

    @field:Schema(description = "当前空间数")
    val spaceCount: Int,

    @field:Schema(description = "最大空间数（-1 表示无限制）")
    val maxSpaces: Int,

    @field:Schema(description = "当前用户数")
    val userCount: Int,

    @field:Schema(description = "最大用户数（-1 表示无限制）")
    val maxUsers: Int,

    @field:Schema(description = "是否可以创建新空间")
    val canCreateSpace: Boolean,

    @field:Schema(description = "是否可以创建新用户")
    val canCreateUser: Boolean,

    @field:Schema(description = "当前应用数（软删除不计，integration-scenarios 029）")
    val applicationCount: Int = 0,

    @field:Schema(description = "最大应用数（-1 表示无限制）")
    val maxApplications: Int = 10,

    @field:Schema(description = "是否可以创建新应用")
    val canCreateApplication: Boolean = true
)
