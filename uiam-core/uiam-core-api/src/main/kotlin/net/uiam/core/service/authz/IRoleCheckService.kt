package net.uiam.core.service.authz

/**
 * 角色权限检查服务
 *
 * 提供当前用户的角色权限判断能力。
 * 由 uiam-authz-biz 提供具体实现，解耦 core 对 authz 的直接依赖。
 *
 * @author UIAM Team
 */
interface IRoleCheckService {

    /**
     * 判断当前用户是否为系统管理员
     */
    fun isSystemAdmin(): Boolean

    /**
     * 判断当前用户是否为租户管理员
     */
    fun isTenantAdmin(): Boolean
}
