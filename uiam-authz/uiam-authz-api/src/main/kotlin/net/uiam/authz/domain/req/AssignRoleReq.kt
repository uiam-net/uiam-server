package net.uiam.authz.domain.req

/**
 * 分配角色请求
 *
 * @author UIAM Team
 * @since 1.0.0
 */
data class AssignRoleReq(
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
