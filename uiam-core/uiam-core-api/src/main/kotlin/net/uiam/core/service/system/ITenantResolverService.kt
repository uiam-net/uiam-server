package net.uiam.core.service.system

import net.uiam.core.domain.resp.TenantResp

/**
 * 租户解析服务
 *
 * 用于从域名、Header、参数等识别租户
 *
 * @author UIAM Team
 * @since 2026-02-10
 */
interface ITenantResolverService {

    /**
     * 根据自定义域名查询租户
     *
     * @param domain 自定义域名
     * @return 租户信息，如果不存在或未验证则返回 null
     */
    fun getTenantByDomain(domain: String): TenantResp?

    /**
     * 根据租户代码查询租户
     *
     * @param code 租户代码
     * @return 租户信息，如果不存在则返回 null
     */
    fun getTenantByCode(code: String): TenantResp?

    /**
     * 根据租户 UUID 查询租户
     *
     * @param uuid 租户 UUID
     * @return 租户信息，如果不存在则返回 null
     */
    fun getTenantByUuid(uuid: String): TenantResp?

    /**
     * 根据租户ID查询租户
     *
     * @param id 租户ID
     * @return 租户信息，如果不存在则返回 null
     */
    fun getTenantById(id: Long): TenantResp?

    /**
     * 验证租户是否有效
     *
     * @param tenantId 租户ID
     * @return true-有效，false-无效或不存在
     */
    fun validateTenant(tenantId: Long): Boolean
}
