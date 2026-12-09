package net.uiam.core.service.system

import tech.zhenbei.unilibs.rest.pagination.PageResult
import net.uiam.core.domain.enums.TenantStatusEnum
import net.uiam.core.domain.query.TenantQuery
import net.uiam.core.domain.resp.TenantResp
import net.uiam.core.domain.resp.TenantStatisticsResp

/**
 * 租户服务接口
 *
 * 提供租户的完整生命周期管理：
 * - CRUD 操作
 * - 批量操作
 * - 软删除/恢复
 * - 状态管理
 * - 高级查询
 * - 统计分析
 *
 * @author UIAM Team
 */
interface ITenantBaseService {

    // ========== 基础 CRUD ==========

    /**
     * 根据代码获取租户
     */
    fun getByCode(code: String): TenantResp?

    /**
     * 根据ID获取租户
     */
    fun getById(id: Long): TenantResp?

    /**
     * 根据 UUID 获取租户
     */
    fun getByUuid(uuid: String): TenantResp?

    /**
     * 创建租户
     */
    fun createTenant(tenant: TenantResp): TenantResp

    /**
     * 更新租户
     */
    fun updateTenant(tenant: TenantResp): TenantResp

    /**
     * 删除租户（物理删除）
     */
    fun deleteTenant(id: Long)

    /**
     * 分页查询租户列表
     */
    fun pageList(pageNum: Int, pageSize: Int): PageResult<TenantResp>

    // ========== 批量操作 ==========

    /**
     * 批量创建租户
     *
     * @param tenants 租户列表
     * @return 成功创建的租户列表
     */
    fun batchCreate(tenants: List<TenantResp>): List<TenantResp>

    /**
     * 批量删除租户（物理删除）
     *
     * @param ids 租户ID列表
     */
    fun batchDelete(ids: List<Long>)

    /**
     * 批量更新租户状态
     *
     * @param ids 租户ID列表
     * @param status 状态值（0-禁用，1-启用）
     */
    fun batchUpdateStatus(ids: List<Long>, status: Int)

    // ========== 软删除/恢复 ==========

    /**
     * 软删除租户
     *
     * @param id 租户ID
     * @param operatorId 操作人ID
     */
    fun softDelete(id: Long, operatorId: Long?)

    /**
     * 批量软删除租户
     *
     * @param ids 租户ID列表
     * @param operatorId 操作人ID
     */
    fun batchSoftDelete(ids: List<Long>, operatorId: Long?)

    /**
     * 恢复已软删除的租户
     *
     * @param id 租户ID
     * @param operatorId 操作人ID
     */
    fun restore(id: Long, operatorId: Long?)

    /**
     * 批量恢复租户
     *
     * @param ids 租户ID列表
     * @param operatorId 操作人ID
     */
    fun batchRestore(ids: List<Long>, operatorId: Long?)

    // ========== 验证 ==========

    /**
     * 验证租户数据
     *
     * @param tenant 租户数据
     * @throws IllegalArgumentException 如果验证失败
     */
    fun validate(tenant: TenantResp)

    /**
     * 验证租户数据（创建时）
     *
     * @param tenant 租户数据
     * @throws IllegalArgumentException 如果验证失败
     */
    fun validateForCreate(tenant: TenantResp)

    /**
     * 验证租户数据（更新时）
     *
     * @param tenant 租户数据
     * @throws IllegalArgumentException 如果验证失败
     */
    fun validateForUpdate(tenant: TenantResp)

    // ========== 状态管理 ==========

    /**
     * 检查是否可以转换到目标状态
     *
     * @param id 租户ID
     * @param targetStatus 目标状态
     * @return true 如果可以转换
     */
    fun canTransitionTo(id: Long, targetStatus: TenantStatusEnum): Boolean

    /**
     * 执行状态转换
     *
     * @param id 租户ID
     * @param targetStatus 目标状态
     * @param operatorId 操作人ID
     * @throws IllegalStateException 如果转换不被允许
     */
    fun transitionTo(id: Long, targetStatus: TenantStatusEnum, operatorId: Long?)

    /**
     * 更新租户状态
     *
     * @param id 租户ID
     * @param status 状态值（0-禁用，1-启用）
     */
    fun updateStatus(id: Long, status: Int)

    /**
     * 检查租户是否已过期
     */
    fun isExpired(tenantId: Long): Boolean

    /**
     * 获取租户当前状态
     *
     * @param id 租户ID
     * @return 当前状态
     */
    fun getStatus(id: Long): TenantStatusEnum?

    // ========== 查询功能 ==========

    /**
     * 高级搜索租户
     *
     * @param query 查询条件
     * @return 分页结果
     */
    fun search(query: TenantQuery): PageResult<TenantResp>

    /**
     * 根据标签查询租户
     */
    fun listByTag(tag: String): List<TenantResp>

    /**
     * 根据多个标签查询租户
     *
     * @param tags 标签列表（OR查询）
     * @return 租户列表
     */
    fun listByTags(tags: List<String>): List<TenantResp>

    /**
     * 根据状态查询租户
     *
     * @param status 租户状态
     * @return 租户列表
     */
    fun listByStatus(status: TenantStatusEnum): List<TenantResp>

    // ========== 统计分析 ==========

    /**
     * 获取租户统计信息
     *
     * @return 统计信息
     */
    fun getStatistics(): TenantStatisticsResp

    // ========== 校验功能 ==========

    /**
     * 校验租户是否存在
     */
    fun validateExists(tenantId: Long)
}
