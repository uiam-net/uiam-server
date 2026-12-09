package net.uiam.authz.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty
import java.io.Serializable
import java.time.OffsetDateTime

/**
 * 用户资源响应
 *
 * 统一返回用户的所有资源，包括：
 * - permissions: 功能权限（用于按钮控制、API 访问控制）
 * - menus: 导航菜单（已根据权限过滤）
 *
 * @author UIAM Team
 * @since 1.0.0
 */
data class UserResourcesResp(
    /**
     * 用户权限列表
     */
    @field:JsonProperty("permissions")
    val permissions: List<PermissionResp>,

    /**
     * 用户菜单列表（已根据权限过滤）
     */
    @field:JsonProperty("menus")
    val menus: List<MenuResp>
) : Serializable {

    /**
     * 菜单响应
     *
     * @author UIAM Team
     * @since 1.0.0
     */
    data class MenuResp(
        @field:JsonProperty("id")
        val id: String,

        @field:JsonProperty("type")
        val type: Int,               // 1=目录 2=菜单 3=按钮

        @field:JsonProperty("label")
        val label: String,

        @field:JsonProperty("label_en")
        val labelEn: String?,

        @field:JsonProperty("icon")
        val icon: String?,

        @field:JsonProperty("router")
        val router: String?,

        @field:JsonProperty("state")
        val state: Int,              // 0=禁用 1=启用

        @field:JsonProperty("order")
        val order: Int,

        @field:JsonProperty("parent_id")
        val parentId: String?,

        @field:JsonProperty("rule")
        val rule: String?,           // 权限代码（null 表示公共菜单）

        @field:JsonProperty("created_at")
        val createdAt: OffsetDateTime?,

        @field:JsonProperty("updated_at")
        val updatedAt: OffsetDateTime?
    ) : Serializable {
        companion object {
            private const val serialVersionUID = 1L
        }
    }

    companion object {
        private const val serialVersionUID = 1L
    }
}
