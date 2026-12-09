package net.uiam.authz.domain.req

import jakarta.validation.constraints.NotEmpty

/**
 * 批量分配角色请求
 *
 * @author UIAM Team
 * @since 1.0.0
 */
data class BatchAssignRoleReq(
    /**
     * 用户ID列表
     */
    @field:NotEmpty(message = "用户ID列表不能为空")
    val userIds: List<String>?,

    /**
     * 角色ID
     */
    val roleId: String?,

    /**
     * 创建者ID
     */
    val createdBy: Long?,

    /**
     * 空间ID（可选，用于空间级别权限隔离）
     */
    val spaceId: String? = null
)
