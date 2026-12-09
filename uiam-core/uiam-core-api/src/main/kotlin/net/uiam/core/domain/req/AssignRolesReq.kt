package net.uiam.core.domain.req

import com.fasterxml.jackson.annotation.JsonProperty

/**
 * 分配角色请求
 *
 * @author UIAM Team
 * @since 2026-02-05
 */
data class AssignRolesReq(
    /** 角色ID列表 */
    @field:JsonProperty("role_ids")
    val roleIds: List<String>
)
