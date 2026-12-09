package net.uiam.dept.domain.entity

import net.uiam.dept.domain.enums.OrganizationStatusEnum
import net.uiam.dept.domain.enums.OrganizationTypeEnum
import java.time.OffsetDateTime

/**
 * 组织实体
 *
 * @author UIAM Team
 * @since 1.0.0
 */
data class OrganizationEntity(
    var id: Long? = null,

    /**
     * 全局唯一标识
     */
    var uuid: String? = null,

    /**
     * 租户ID
     */
    var tenantId: Long? = null,

    /**
     * 父组织ID
     */
    var parentId: Long? = null,

    /**
     * 组织类型
     */
    var type: OrganizationTypeEnum? = null,

    /**
     * 组织代码（租户内唯一）
     */
    var code: String? = null,

    /**
     * 组织名称
     */
    var name: String? = null,

    /**
     * 组织描述
     */
    var description: String? = null,

    /**
     * 负责人用户ID
     */
    var leaderId: Long? = null,

    /**
     * 父路径（用于快速查询，如：/1/2/3）
     */
    var parentPath: String? = null,

    /**
     * 树路径（用于快速查询）
     */
    var treePath: String? = null,

    /**
     * 层级路径（Materialized Path: /parent_id/child_id/）
     */
    var path: String? = null,

    /**
     * 层级深度（根节点为0）
     */
    var level: Int? = 0,

    /**
     * 排序号（同级内排序）
     */
    var sortOrder: Int? = 0,

    /**
     * 最大用户数限制（-1表示无限制）
     */
    var quotaMaxUsers: Int? = -1,

    /**
     * 最大下级部门数限制（-1表示无限制）
     */
    var quotaMaxDepts: Int? = -1,

    /**
     * 状态（0-禁用, 1-启用）
     */
    var status: Int? = 1,

    /**
     * 创建人ID
     */
    var createdBy: Long? = null,

    /**
     * 更新人ID
     */
    var updatedBy: Long? = null,

    /**
     * 创建时间
     */
    var createdAt: OffsetDateTime? = null,

    /**
     * 更新时间
     */
    var updatedAt: OffsetDateTime? = null,

    /**
     * 删除时间
     */
    var deletedAt: OffsetDateTime? = null,

    /**
     * 删除人ID
     */
    var deletedBy: String? = null
) {

    // ========== 便捷方法 ==========

    /**
     * 是否为根节点（公司）
     */
    fun isRoot(): Boolean {
        return parentId == null && type == OrganizationTypeEnum.COMPANY
    }

    /**
     * 是否启用
     */
    fun isActive(): Boolean {
        return status == 1 && deletedAt == null
    }

    /**
     * 是否已删除
     */
    fun isDeleted(): Boolean {
        return deletedAt != null
    }

    /**
     * 获取状态枚举
     */
    fun getStatusEnum(): OrganizationStatusEnum {
        return OrganizationStatusEnum.fromOrganization(status)
    }
}
