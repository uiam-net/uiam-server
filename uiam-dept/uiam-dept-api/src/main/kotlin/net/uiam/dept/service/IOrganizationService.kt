package net.uiam.dept.service

import net.uiam.core.domain.resp.MembershipResp
import net.uiam.dept.domain.req.CreateOrgReq
import net.uiam.dept.domain.req.UpdateOrgReq
import net.uiam.dept.domain.resp.*

/**
 * 组织服务接口
 *
 * @author UIAM Team
 * @since 1.0.0
 */
interface IOrganizationService {

    // ========== CRUD 基础操作 ==========

    /**
     * 创建组织
     */
    fun create(req: CreateOrgReq): OrganizationResp

    /**
     * 更新组织
     */
    fun update(id: Long, req: UpdateOrgReq): OrganizationResp

    /**
     * 删除组织（软删除）
     */
    fun delete(id: Long): Boolean

    /**
     * 根据ID查询
     */
    fun getById(id: Long): OrganizationResp?

    /**
     * 根据UUID查询
     */
    fun getByUuid(uuid: String): OrganizationResp?

    /**
     * 根据代码查询
     */
    fun getByCode(tenantId: Long, code: String): OrganizationResp?

    // ========== 树形操作 ==========

    /**
     * 获取组织树
     */
    fun getTree(tenantId: Long): List<OrganizationTreeNode>

    /**
     * 获取直接子节点
     */
    fun getChildren(parentId: Long): List<OrganizationResp>

    /**
     * 获取所有子孙节点
     */
    fun getDescendants(orgId: Long): List<OrganizationResp>

    /**
     * 获取所有祖先节点
     */
    fun getAncestors(orgId: Long): List<OrganizationResp>

    /**
     * 移动节点到新的父节点
     */
    fun moveTo(parentId: Long?, childId: Long): Boolean

    /**
     * 移动节点到目标节点之前
     */
    fun moveBefore(targetId: Long, sourceId: Long): Boolean

    /**
     * 移动节点到目标节点之后
     */
    fun moveAfter(targetId: Long, sourceId: Long): Boolean

    // ========== 高级操作 ==========

    /**
     * 合并组织（将source合并到target）
     */
    fun merge(targetId: Long, sourceId: Long): Boolean

    /**
     * 拆分组织
     */
    fun split(orgId: Long, newNames: List<String>): List<OrganizationResp>

    // ========== 成员管理 ==========

    /**
     * 获取组织成员
     */
    fun getMembers(orgId: Long, spaceId: Long): List<MembershipResp>

    /**
     * 添加成员
     */
    fun addMember(orgId: Long, membershipId: Long, spaceId: Long, isPrimary: Boolean = false, positionTitle: String? = null): Boolean

    /**
     * 移除成员
     */
    fun removeMember(orgId: Long, membershipId: Long, spaceId: Long): Boolean

    /**
     * 转移成员到另一个组织
     */
    fun transferMember(membershipId: Long, fromOrgId: Long, toOrgId: Long, spaceId: Long): Boolean

    /**
     * 设置成员的主部门
     */
    fun setPrimaryOrg(membershipId: Long, orgId: Long, spaceId: Long): Boolean

    /**
     * 获取成员所属的所有组织
     */
    fun getOrganizationsByMembership(membershipId: Long, spaceId: Long): List<OrganizationResp>

    // ========== 权限继承 ==========

    /**
     * 获取继承的权限（TODO: 实现权限模块后完成）
     */
    fun getInheritedPermissions(orgId: Long): Set<Any>  // TODO: 改为Permission类型

    /**
     * 获取数据范围
     */
    fun getDataScope(orgId: Long): DataScope

    // ========== 配额管理 ==========

    /**
     * 检查配额
     */
    fun checkQuota(orgId: Long): Boolean

    /**
     * 获取配额使用情况
     */
    fun getQuotaUsage(orgId: Long): OrganizationQuotaUsage

    // ========== 统计查询 ==========

    /**
     * 获取组织统计信息
     */
    fun getStatistics(tenantId: Long): OrganizationStatistics

    /**
     * 刷新组织树缓存
     */
    fun refreshTreeCache(tenantId: Long)
}
