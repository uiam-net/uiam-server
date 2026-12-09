package net.uiam.core.service.system

import tech.zhenbei.unilibs.rest.pagination.PageResult
import net.uiam.core.domain.enums.TenantStatusEnum
import net.uiam.core.domain.query.TenantQuery
import net.uiam.core.domain.req.*
import net.uiam.core.domain.resp.BatchResultResp
import net.uiam.core.domain.resp.TenantQuotaResp
import net.uiam.core.domain.resp.TenantResp
import net.uiam.core.domain.resp.TenantStatisticsResp

/**
 * 系统管理员 - 租户服务接口
 *
 * 提供系统管理员管理所有租户的服务方法：
 * - 跨租户查询
 * - 租户生命周期管理
 * - 全局统计
 *
 * @author UIAM Team
 * @since 2026-02-05
 */
interface ITenantService {

    /**
     * 分页查询所有租户
     *
     * @param pageNum 页码
     * @param pageSize 每页大小
     * @param keyword 搜索关键词（可选）
     * @return 分页结果
     */
    fun pageTenants(pageNum: Long, pageSize: Long, keyword: String?): PageResult<TenantResp>

    /**
     * 根据ID查询租户
     *
     * @param id 租户ID
     * @return 租户实体，不存在返回null
     */
    fun getTenantById(id: Long): TenantResp?

    /**
     * 根据 UUID 查询租户
     *
     * @param uuid 租户 UUID
     * @return 租户实体，不存在返回null
     */
    fun getTenantByUuid(uuid: String): TenantResp?


    /**
     * 根据租户ID（String）获取租户
     *
     * @param tenantId 租户ID（String）
     * @return 租户实体，不存在返回null
     */
    fun getByTenantId(tenantId: Long): TenantResp?
    /**
     * 创建租户
     *
     * @param request 创建请求
     * @return 创建的租户
     */
    fun createTenant(request: TenantCreateReq): TenantResp

    /**
     * 更新租户
     *
     * @param id 租户ID
     * @param request 更新请求
     * @return 更新后的租户
     */
    fun updateTenant(id: Long, request: TenantUpdateReq): TenantResp

    /**
     * 删除租户（物理删除）
     *
     * @param id 租户ID
     */
    fun deleteTenant(id: Long)

    /**
     * 更新租户状态
     *
     * @param id 租户ID
     * @param status 状态（0-禁用，1-启用）
     */
    fun updateTenantStatus(id: Long, status: Int)

    /**
     * 获取全局租户统计
     *
     * @return 统计数据
     */
    fun getGlobalStats(): Map<String, Any>

    // ========== 配额管理 ==========

    /**
     * 获取租户配额信息
     *
     * @param tenantId 租户ID
     * @return 配额信息
     */
    fun getTenantQuota(tenantId: Long): TenantQuotaResp

    /**
     * 调整租户配额
     *
     * @param tenantId 租户ID
     * @param request 配额调整请求
     */
    fun adjustQuota(tenantId: Long, request: TenantQuotaAdjustReq): TenantResp

    // ========== 租户续费 ==========

    /**
     * 续费租户
     *
     * @param tenantId 租户ID
     * @param request 续费请求
     * @return 更新后的租户
     */
    fun renewTenant(tenantId: Long, request: TenantRenewReq): TenantResp

    /**
     * 检查租户是否已过期
     *
     * @param tenantId 租户ID
     * @return true 如果已过期
     */
    fun isTenantExpired(tenantId: Long): Boolean

    // ========== P0: 核心缺失功能 ==========

    /**
     * 根据代码查询租户
     *
     * @param code 租户代码
     * @return 租户实体，不存在返回null
     */
    fun getTenantByCode(code: String): TenantResp?

    /**
     * 软删除租户
     *
     * @param id 租户ID
     * @param operatorId 操作人ID
     */
    fun softDeleteTenant(id: Long, operatorId: String?)

    /**
     * 恢复已软删除的租户
     *
     * @param id 租户ID
     * @param operatorId 操作人ID
     */
    fun restoreTenant(id: Long, operatorId: String?)

    // ========== P1: 批量操作 ==========

    /**
     * 批量删除租户
     *
     * @param request 批量删除请求
     * @return 成功删除的租户数量
     */
    fun batchDeleteTenants(request: TenantBatchDeleteReq): BatchResultResp

    /**
     * 批量更新租户状态
     *
     * @param request 批量更新状态请求
     * @return 成功更新的租户数量
     */
    fun batchUpdateTenantStatus(request: TenantStatusBatchUpdateReq): BatchResultResp

    // ========== P1: 状态管理 ==========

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
     * @param request 状态转换请求
     * @param operatorId 操作人ID
     */
    fun transitionTo(id: Long, request: TenantStatusTransitionReq, operatorId: String?)

    /**
     * 获取租户当前状态（枚举）
     *
     * @param id 租户ID
     * @return 当前状态
     */
    fun getTenantStatus(id: Long): TenantStatusEnum?

    // ========== P1: 高级查询 ==========

    /**
     * 高级搜索租户
     *
     * @param query 查询条件
     * @return 分页结果
     */
    fun searchTenants(query: TenantQuery): PageResult<TenantResp>

    /**
     * 根据状态查询租户列表
     *
     * @param status 租户状态
     * @return 租户列表
     */
    fun listTenantsByStatus(status: TenantStatusEnum): List<TenantResp>

    // ========== P1: 统计分析 ==========

    /**
     * 获取租户统计信息（详细版本）
     *
     * @return 统计信息
     */
    fun getTenantStatistics(): TenantStatisticsResp
}
