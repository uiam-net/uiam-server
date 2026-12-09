package net.uiam.authz.domain.resp

import com.fasterxml.jackson.annotation.JsonIgnore
import com.fasterxml.jackson.annotation.JsonProperty
import java.io.Serializable
import java.time.LocalDateTime

/**
 * 权限响应 DTO
 *
 * @author UIAM Team
 */
data class PermissionResp(
    /** 权限ID */
    @field:JsonProperty("id")
    val id: String? = null,

    /** 权限内部主键 */
    @field:JsonIgnore
    val internalId: Long? = null,

    /** 租户ID */
    @field:JsonProperty("tenant_id")
    val tenantId: String? = null,

    /** 租户内部主键 */
    @field:JsonIgnore
    val internalTenantId: Long? = null,

    /** 空间ID */
    @field:JsonProperty("space_id")
    val spaceId: String? = null,

    /** 空间内部主键 */
    @field:JsonIgnore
    val internalSpaceId: Long? = null,

    /** 权限代码 */
    @field:JsonProperty("code")
    val code: String? = null,

    /** 权限名称 */
    @field:JsonProperty("name")
    val name: String? = null,

    /** 权限类型 */
    @field:JsonProperty("type")
    val type: String? = null,

    /** 权限分类 */
    @field:JsonProperty("category")
    val category: String? = null,

    /** 父权限ID */
    @field:JsonProperty("parent_id")
    val parentId: String? = null,

    /** 父权限内部主键 */
    @field:JsonIgnore
    val internalParentId: Long? = null,

    /** 权限路径 */
    @field:JsonProperty("path")
    val path: String? = null,

    /** HTTP 方法 */
    @field:JsonProperty("method")
    val method: String? = null,

    /** 权限描述 */
    @field:JsonProperty("description")
    val description: String? = null,

    /** 排序顺序 */
    @field:JsonProperty("sort_order")
    val sortOrder: Int = 0,

    /** 状态 */
    @field:JsonProperty("status")
    val status: Int = 1,

    /** 是否系统权限 */
    @field:JsonProperty("is_system")
    val isSystem: Boolean = false,

    /** 子权限数量 */
    @field:JsonProperty("children_count")
    val childrenCount: Int = 0,

    /** 子权限列表（用于树形结构） */
    @field:JsonProperty("children")
    val children: MutableList<PermissionResp>? = null,

    /** 创建时间 */
    @field:JsonProperty("created_at")
    val createdAt: LocalDateTime? = null
) : Serializable {
    companion object {
        private const val serialVersionUID = 1L
    }
}
