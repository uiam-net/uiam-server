package net.uiam.dept.domain.resp

import net.uiam.dept.domain.enums.OrganizationTypeEnum

/**
 * 组织树节点DTO
 *
 * @author UIAM Team
 * @since 1.0.0
 */
class OrganizationTreeNode {
    /**
     * 组织ID
     */
    var id: String? = null

    /**
     * 组织名称
     */
    var name: String? = null

    /**
     * 组织代码
     */
    var code: String? = null

    /**
     * 组织类型
     */
    var type: OrganizationTypeEnum? = null

    /**
     * 层级深度
     */
    var level: Int? = null

    /**
     * 父组织ID
     */
    var parentId: String? = null

    /**
     * 排序号
     */
    var sortOrder: Int? = null

    /**
     * 是否启用
     */
    var status: Int? = null

    /**
     * 子节点列表
     */
    var children: List<OrganizationTreeNode> = mutableListOf()

    /**
     * 是否有子节点
     */
    var hasChildren: Boolean = false

    /**
     * 负责人ID
     */
    var leaderId: String? = null

    override fun toString(): String {
        return "OrganizationTreeNode(id=$id, name=$name, type=$type, level=$level, childrenCount=${children.size})"
    }
}
