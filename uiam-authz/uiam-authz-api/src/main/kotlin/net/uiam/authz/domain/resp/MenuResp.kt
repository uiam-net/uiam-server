package net.uiam.authz.domain.resp

import com.fasterxml.jackson.annotation.JsonIgnore
import java.time.OffsetDateTime

/**
 * 菜单管理响应 DTO（管理面完整契约；uuid 出网，实体不出契约）。
 *
 * @author UIAM Team
 * @since 2026-10-03
 */
data class MenuResp(
    /** 菜单UUID */
    val id: String?,
    /** 内部主键ID */
    @field:JsonIgnore
    val internalId: Long? = null,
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
    /** 父菜单UUID（根菜单为 null） */
    val parentId: String? = null,
    /** 权限代码（为空表示公共菜单） */
    val rule: String? = null,
    /** 是否可见 */
    val isVisible: Boolean? = null,
    /** 子菜单列表 */
    val children: List<MenuResp>? = null,
    /** 创建时间 */
    val createdAt: OffsetDateTime? = null,
    /** 更新时间 */
    val updatedAt: OffsetDateTime? = null
)
