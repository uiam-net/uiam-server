package net.uiam.core.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty

import java.io.Serializable
import java.time.OffsetDateTime

/**
 * 租户创建结果
 *
 * @author UIAM Team
 * @since 2026-02-08
 */
data class TenantCreateResp(
    /**
     * 租户ID
     */
    @field:JsonProperty("tenant_id")
    val tenantId: String,

    /**
     * 租户代码
     */
    @field:JsonProperty("tenant_code")
    val tenantCode: String,

    /**
     * 租户名称
     */
    @field:JsonProperty("tenant_name")
    val tenantName: String,

    /**
     * 管理员用户ID（可为空，如果租户创建时未创建管理员）
     */
    @field:JsonProperty("admin_user_id")
    val adminUserId: String?,

    /**
     * 管理员用户名（可为空，如果租户创建时未创建管理员）
     */
    @field:JsonProperty("admin_username")
    val adminUsername: String?,

    /**
     * 超级管理员角色ID（可为空，如果租户创建时未创建角色）
     */
    @field:JsonProperty("super_admin_role_id")
    val superAdminRoleId: String?,

    /**
     * 默认空间ID
     */
    @field:JsonProperty("default_space_id")
    val defaultSpaceId: String,

    /**
     * 初始化的资源信息
     */
    @field:JsonProperty("initial_resources")
    val initialResources: Map<String, Any>,

    /**
     * 创建时间
     */
    @field:JsonProperty("created_at")
    val createdAt: OffsetDateTime
) : Serializable {
    companion object {
        private const val serialVersionUID = 1L
    }
}
