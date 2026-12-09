package net.uiam.core.service.tenant

import net.uiam.core.domain.req.TenantSettingsUpdateReq
import net.uiam.core.domain.resp.TenantSettingsResp

/**
 * 租户设置服务接口
 *
 * @author UIAM Team
 * @since 2026-03-08
 */
interface ITenantSettingsService {
    /**
     * 获取当前租户设置
     *
     * @return 租户设置响应
     */
    fun getCurrentTenantSettings(): TenantSettingsResp

    /**
     * 更新当前租户设置
     *
     * @param request 更新请求
     * @return 更新后的租户设置
     */
    fun updateCurrentTenantSettings(request: TenantSettingsUpdateReq): TenantSettingsResp

    /**
     * 获取租户设置（根据租户ID）
     *
     * @param tenantId 租户ID
     * @return 租户设置，不存在返回null
     */
    fun getTenantSettings(tenantId: Long): TenantSettingsResp?

    /**
     * 初始化租户设置（租户创建时调用）
     *
     * @param tenantId 租户ID
     * @param maxUsers 最大用户数
     * @param maxSpaces 最大空间数
     */
    fun initTenantSettings(tenantId: Long, maxUsers: Int = 100, maxSpaces: Int = 10)
}
