package net.uiam.core.service.system

import net.uiam.core.domain.enums.TenantQuotaTypeEnum
import net.uiam.core.domain.resp.TenantQuotaUsageResp

/**
 * 租户配额服务接口
 *
 * 管理租户的配额限制：
 * - 用户数配额
 * - 空间数配额
 * - 配额使用统计
 * - 配额超限检查
 *
 * @author UIAM Team
 */
interface ITenantQuotaService {

    /**
     * 检查租户是否可以创建新用户
     *
     * @param tenantId 租户ID
     * @return true-可以创建，false-配额已满
     */
    fun canCreateUser(tenantId: Long): Boolean

    /**
     * 检查租户是否可以创建新空间
     *
     * @param tenantId 租户ID
     * @return true-可以创建，false-配额已满
     */
    fun canCreateSpace(tenantId: Long): Boolean

    /**
     * 检查租户是否可以创建新数字员工（Agent Principal）
     *
     * @param tenantId 租户ID
     * @return true-可以创建，false-配额已满
     */
    fun canCreateAgent(tenantId: Long): Boolean

    /**
     * 获取租户的配额使用情况
     *
     * @param tenantId 租户ID
     * @return 配额统计信息
     */
    fun getQuotaUsage(tenantId: Long): TenantQuotaUsageResp

    /**
     * 更新租户配额
     *
     * @param tenantId 租户ID
     * @param userQuota 用户配额（-1表示无限制）
     * @param spaceQuota 空间配额（-1表示无限制）
     */
    fun updateQuota(tenantId: Long, userQuota: Int, spaceQuota: Int)

    /**
     * 检查并抛出异常（如果配额已满）
     *
     * @param tenantId 租户ID
     * @param quotaType 配额类型（user/space）
     */
    fun checkQuotaOrThrow(tenantId: Long, quotaType: TenantQuotaTypeEnum)
}
