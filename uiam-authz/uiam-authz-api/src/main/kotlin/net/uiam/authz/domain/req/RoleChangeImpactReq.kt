package net.uiam.authz.domain.req

import com.fasterxml.jackson.annotation.JsonProperty

/**
 * 角色权限变更影响说明请求（role-change-impact P7）
 *
 * @author UIAM Team
 * @since 2026-09-10
 */
data class RoleChangeImpactReq(
    /**
     * 候选完整权限集（保存后的目标状态，非增量），权限 uuid 键控——与赋权接口
     * POST /admv1/roles/{id}/permissions 同键空间；空集 = 清空角色全部权限（合法 diff）
     */
    @field:JsonProperty("permission_uuids")
    val permissionUuids: List<String> = emptyList()
)
