package net.uiam.dept.domain.resp

/**
 * 用户组角色关联项响应 DTO（uuid 出网）。
 *
 * @author UIAM Team
 * @since 2026-10-03
 */
data class GroupRoleItemResp(
    /** 角色 UUID */
    val roleId: String? = null,
    /** 空间 UUID（全局角色为 null） */
    val spaceId: String? = null
)
