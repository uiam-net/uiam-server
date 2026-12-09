package net.uiam.authz.domain.resp

import com.fasterxml.jackson.annotation.JsonIgnore
import net.uiam.authz.domain.enums.DataScopeEnum
import java.time.OffsetDateTime

/**
 * 角色响应
 *
 * 实现 [java.io.Serializable]：该对象会被 @Cacheable("user:roles") 以 JDK 序列化写入 Redis。
 * v2（2026-11-01）：dataScope 从硬编码 Int 1 变更为真实配置（小写枚举 wire 值）、
 * dataScopeOrgIds 变更为组织 uuid 列表——部署时需清理存量 user:roles 缓存。
 *
 * @author UIAM Team
 * @since 1.0.0
 */
data class RoleResp(
    val id: String?,
    @field:JsonIgnore
    val internalId: Long? = null,
    val tenantId: String?,
    @field:JsonIgnore
    val internalTenantId: Long? = null,
    val name: String?,
    val code: String?,
    val type: String?,
    val level: Int? = null,
    val parentRoleUuid: String? = null,  // 父角色 uuid（RBAC1 继承链，NULL=根角色）
    val maxMembers: Int? = null,  // 持有主体数上限（RBAC2 基数约束，NULL=不限）
    val allPermissionsScope: String? = null,  // 权限范围：system/tenant/space/null
    val status: Int?,
    val sort: Int?,
    val dataScope: DataScopeEnum? = null,  // 数据范围（读 authz_role_data_permissions 回填；null=未配置）
    val dataScopeOrgIds: List<String>? = null,  // 自定义数据范围组织 uuid 列表（仅 custom）
    val isDefault: Boolean?,
    val isBuiltin: Boolean? = false,  // 是否为内置角色
    val description: String?,
    val remark: String?,
    val createdAt: OffsetDateTime?,
    val userCount: Int? = 0,        // 用户数量
    val permissionCount: Int? = 0   // 权限数量
) : java.io.Serializable {

    companion object {
        private const val serialVersionUID = 2L
    }

    /**
     * 是否拥有 scope 级别权限（非显式绑定）
     */
    fun hasScope(): Boolean = !allPermissionsScope.isNullOrEmpty()

    /**
     * 是否为系统级 scope（拥有所有权限）
     */
    fun isSystemScope(): Boolean = allPermissionsScope == "system"
}
