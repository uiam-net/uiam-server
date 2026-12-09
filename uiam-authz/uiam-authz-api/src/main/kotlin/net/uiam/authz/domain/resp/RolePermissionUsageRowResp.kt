package net.uiam.authz.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty
import java.io.Serializable
import java.time.LocalDateTime

/**
 * 角色权限使用矩阵行（role-mining S6）。
 *
 * 一行 = 租户的一个启用角色 × 其绑定权限 × 持有者使用聚合（authz_subject_roles ×
 * authz_role_permissions × authz_permissions(path 非空) × authz_api_usage 读时 join）。
 * 归因口径：角色持有者使用（多角色成员的使用计入其每个角色，见 spec §2）。
 * usage_status 口径与权限使用分析（S5）一致，以 days 窗口为界。
 *
 * @author UIAM Team
 * @since 2026-09-13
 */
data class RolePermissionUsageRowResp(

    /** 角色 uuid */
    @field:JsonProperty("role_uuid")
    val roleUuid: String? = null,

    /** 角色码 */
    @field:JsonProperty("role_code")
    val roleCode: String? = null,

    /** 角色名 */
    @field:JsonProperty("role_name")
    val roleName: String? = null,

    /** 该角色的成员持有者数（USER 主体、未删） */
    @field:JsonProperty("holder_count")
    val holderCount: Int = 0,

    /** 权限 uuid */
    @field:JsonProperty("permission_uuid")
    val permissionUuid: String? = null,

    /** 权限码 */
    @field:JsonProperty("permission_code")
    val permissionCode: String? = null,

    /** 权限名 */
    @field:JsonProperty("permission_name")
    val permissionName: String? = null,

    /** 绑定 HTTP 方法 */
    @field:JsonProperty("method")
    val method: String? = null,

    /** 绑定端点模板（归一化形态） */
    @field:JsonProperty("path")
    val path: String? = null,

    /** 持有者全历史采样调用总数 */
    @field:JsonProperty("total_use_count")
    val totalUseCount: Long = 0,

    /** 持有者去重成员数 */
    @field:JsonProperty("member_count")
    val memberCount: Int = 0,

    /** 窗口内活跃成员数 */
    @field:JsonProperty("active_member_count")
    val activeMemberCount: Int = 0,

    /** 持有者最近一次使用（无使用为 null） */
    @field:JsonProperty("last_used_at")
    val lastUsedAt: LocalDateTime? = null,

    /** ACTIVE / DORMANT / NEVER_USED（口径同 S5） */
    @field:JsonProperty("usage_status")
    val usageStatus: String? = null,
) : Serializable
