package net.uiam.authz.domain.req

/**
 * 创建/更新菜单请求 DTO（管理面；uuid 入网，实体不入契约）。
 *
 * 更新语义为三态：字段缺省（null）=保持不变；parentId 空串=解绑为根菜单。
 *
 * @author UIAM Team
 * @since 2026-10-03
 */
data class MenuSaveReq(
    /** 菜单代码 */
    val code: String? = null,
    /** 菜单类型：1=目录 2=菜单 3=按钮 */
    val type: Int? = null,
    /** 菜单名称（中文） */
    val label: String? = null,
    /** 菜单名称（英文） */
    val labelEn: String? = null,
    /** 图标名称 */
    val icon: String? = null,
    /** 路由路径 */
    val router: String? = null,
    /** 状态：0=禁用 1=启用 */
    val state: Int? = null,
    /** 排序 */
    val sortOrder: Int? = null,
    /** 父菜单UUID（根菜单为 null；更新时空串=解绑为根菜单） */
    val parentId: String? = null,
    /** 权限代码（为空表示公共菜单） */
    val rule: String? = null,
    /** 是否可见 */
    val isVisible: Boolean? = null
)
