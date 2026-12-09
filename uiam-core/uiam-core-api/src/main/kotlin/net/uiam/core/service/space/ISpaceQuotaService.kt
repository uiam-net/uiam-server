package net.uiam.core.service.space

import net.uiam.core.domain.resp.QuotaUsageResp

/**
 * 空间配额服务接口
 *
 * 以 TenantSettings（tenant_configs KV 存储）为配额唯一数据源。
 * 配额键：quota.max_users, quota.max_spaces
 * 值为 -1 表示无限制。
 *
 * @author UIAM Team
 */
interface ISpaceQuotaService {

    /**
     * 检查是否可以创建新空间
     */
    fun canCreateSpace(tenantId: Long): Boolean

    /**
     * 检查是否可以创建新用户
     */
    fun canCreateUser(tenantId: Long, spaceId: Long? = null): Boolean

    /**
     * 获取当前租户的配额使用情况
     */
    fun getQuotaUsage(tenantId: Long): QuotaUsageResp

    /**
     * 获取最大空间数配额（-1 表示无限制）
     */
    fun getMaxSpaces(tenantId: Long): Int

    /**
     * 获取最大用户数配额（-1 表示无限制）
     */
    fun getMaxUsers(tenantId: Long): Int

    /**
     * 检查是否可以创建新应用（integration-scenarios 029）
     */
    fun canCreateApplication(tenantId: Long): Boolean

    /**
     * 获取最大应用数配额（-1 表示无限制）
     */
    fun getMaxApplications(tenantId: Long): Int
}
