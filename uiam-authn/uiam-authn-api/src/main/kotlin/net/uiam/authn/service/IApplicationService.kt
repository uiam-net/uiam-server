package net.uiam.authn.service

import net.uiam.authn.domain.resp.ApplicationResp

interface IApplicationService {

    fun listActiveApplications(): List<ApplicationResp>

    fun getById(id: String): ApplicationResp?

    fun getByCode(code: String): ApplicationResp?

    /**
     * 获取租户的默认登录应用
     *
     * 策略：
     * 1. 查找 clientId = "{tenantCode}-login-client" 的应用
     * 2. 如果找不到，使用 "system-login-client" 作为回退
     *
     * @param tenantId 租户ID
     * @return 默认登录应用，如果不存在则返回null
     */
    fun getTenantDefaultLoginApp(tenantId: Long): ApplicationResp?

    /**
     * 租户未软删应用计数（integration-scenarios 029：应用配额统计口径）。
     * 供 core-biz 配额服务消费（运行期装配，避免 core → authn 实现依赖）。
     */
    fun countActiveApplicationsByTenant(tenantId: Long): Int
}
