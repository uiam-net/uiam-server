package net.uiam.authz.domain.entity

import java.time.OffsetDateTime

/**
 * 菜单实体
 *
 * @author UIAM Team
 * @since 1.0.0
 */
data class MenuEntity(
    /**
     * 菜单ID
     */
    var id: Long? = null,

    /**
     * 菜单UUID
     */
    var uuid: String? = null,

    /**
     * 租户ID
     */
    var tenantId: Long? = null,

    /**
     * 菜单代码
     */
    var code: String? = null,

    /**
     * 菜单类型：1=目录 2=菜单 3=按钮
     */
    var type: Int? = null,

    /**
     * 菜单名称（中文）
     */
    var label: String? = null,

    /**
     * 菜单名称（英文）
     */
    var labelEn: String? = null,

    /**
     * 图标名称
     */
    var icon: String? = null,

    /**
     * 路由路径
     */
    var router: String? = null,

    /**
     * 状态：0=禁用 1=启用
     */
    var state: Int? = null,

    /**
     * 排序
     */
    var sortOrder: Int? = null,

    /**
     * 父菜单ID
     */
    var parentId: Long? = null,

    /**
     * 权限代码（为空表示公共菜单）
     */
    var rule: String? = null,

    /**
     * 是否可见
     */
    var isVisible: Boolean? = null,

    /**
     * 子菜单列表（不映射到数据库）
     */
    var children: List<MenuEntity>? = null,

    /**
     * 删除时间
     */
    var deletedAt: OffsetDateTime? = null,

    var createdBy: Long? = null,

    var createdAt: OffsetDateTime? = null,

    var updatedBy: Long? = null,

    var updatedAt: OffsetDateTime? = null
) {
    /**
     * 是否启用
     */
    fun isEnabled(): Boolean = state == 1 && deletedAt == null

    /**
     * 是否已删除
     */
    fun isDeleted(): Boolean = deletedAt != null
}
