package net.uiam.server.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty

import java.io.Serializable
import java.time.OffsetDateTime

/**
 * 系统初始化结果
 *
 * @author UIAM Team
 * @since 2026-02-08
 */
data class SystemInitResp(
    /**
     * 系统租户ID
     */
    @field:JsonProperty("system_tenant_id")
    val systemTenantId: String,

    /**
     * 默认管理员用户ID
     */
    @field:JsonProperty("admin_user_id")
    val adminUserId: String,

    /**
     * 系统管理员角色ID
     */
    @field:JsonProperty("system_admin_role_id")
    val systemAdminRoleId: String,

    /**
     * 初始化的系统配置
     */
    @field:JsonProperty("initial_config")
    val initialConfig: Map<String, Any>,

    /**
     * 初始化时间
     */
    @field:JsonProperty("initialized_at")
    val initializedAt: OffsetDateTime,

    /**
     * 默认空间ID
     */
    @field:JsonProperty("default_space_id")
    val defaultSpaceId: String? = null,

    /**
     * 默认应用ID
     */
    @field:JsonProperty("default_application_id")
    val defaultApplicationId: String? = null
) : Serializable {
    companion object {
        private const val serialVersionUID = 1L
    }
}

/**
 * 系统初始化状态响应
 *
 * @author UIAM Team
 * @since 2026-02-08
 */
data class SystemInitStatusResp(
    /**
     * 系统是否已初始化
     */
    @field:JsonProperty("initialized")
    val initialized: Boolean,

    /**
     * 初始化时间
     */
    @field:JsonProperty("initialized_at")
    val initializedAt: OffsetDateTime? = null,

    /**
     * 系统租户ID
     */
    @field:JsonProperty("system_tenant_id")
    val systemTenantId: String? = null,

    /**
     * 超级管理员用户ID
     */
    @field:JsonProperty("super_admin_user_id")
    val superAdminUserId: String? = null,

    /**
     * 系统版本
     */
    @field:JsonProperty("version")
    val version: String? = null,

    /**
     * 可以重新初始化（开发环境）
     */
    @field:JsonProperty("can_reinitialize")
    val canReinitialize: Boolean = false
) : Serializable {
    companion object {
        private const val serialVersionUID = 1L
    }
}
