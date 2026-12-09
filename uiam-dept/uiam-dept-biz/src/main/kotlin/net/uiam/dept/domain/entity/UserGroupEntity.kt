package net.uiam.dept.domain.entity

/**
 * 用户组实体
 *
 * 注意：V2.0 架构使用 identity_groups 表名（与 identity_group_members 保持一致）
 *
 * @author UIAM Team
 * @since 2026-02-06
 * @updated 2026-03-21 修复表名为 identity_groups，简化字段匹配数据库
 */
data class UserGroupEntity(
    var id: Long? = null,

    var uuid: String? = null,

    /** 租户ID - V2.0 使用 Long 类型 */
    var tenantId: Long? = null,

    /** 所属空间ID */
    var spaceId: Long? = null,

    /** 用户组代码 */
    var code: String? = null,

    /** 用户组名称 */
    var name: String? = null,

    /** 用户组描述 */
    var description: String? = null,

    /** 用户组类型：system-系统组，custom-自定义组 */
    var type: String? = "custom",

    /** 是否系统用户组（不可删除） - 注意：当前数据库表中无此字段，标记为不存在 */
    var isSystem: Boolean = false,

    /** 优先级（数值越大优先级越高） - 注意：当前数据库表中无此字段，标记为不存在 */
    var priority: Int = 0,

    /** 父用户组ID（支持层级结构） - 注意：当前数据库表中无此字段，标记为不存在 */
    var parentId: String? = null,

    /** 状态：0-禁用，1-启用 */
    var status: Int? = 1,

    /** 删除时间 */
    var deletedAt: java.time.LocalDateTime? = null,

    /** 创建时间 - 由数据库 DEFAULT CURRENT_TIMESTAMP 自动填充 */
    var createdAt: java.time.LocalDateTime? = null,

    /** 更新时间 - 由数据库 ON UPDATE CURRENT_TIMESTAMP 自动更新 */
    var updatedAt: java.time.LocalDateTime? = null
) {
    /** 是否启用 */
    fun isActive(): Boolean = status == 1 && deletedAt == null

    /** 是否已删除 */
    fun isDeleted(): Boolean = deletedAt != null
}
