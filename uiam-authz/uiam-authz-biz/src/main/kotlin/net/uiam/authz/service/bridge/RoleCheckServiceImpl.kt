package net.uiam.authz.service.bridge

import org.springframework.stereotype.Service
import net.uiam.authz.domain.enums.SpecialRoleEnum
import net.uiam.core.service.authz.IRoleCheckService
import net.uiam.core.util.SecurityUtils

/**
 * 角色权限检查服务实现
 *
 * 桥接 core-api 定义的 IRoleCheckService 接口，
 * 使用 authz 模块的 SpecialRoleEnum 提供具体实现。
 *
 * @author UIAM Team
 */
@Service
class RoleCheckServiceImpl : IRoleCheckService {

    override fun isSystemAdmin(): Boolean {
        return SecurityUtils.hasRole(SpecialRoleEnum.SYSTEM_ADMIN.code)
    }

    override fun isTenantAdmin(): Boolean {
        return SecurityUtils.hasRole(SpecialRoleEnum.TENANT_ADMIN.code)
    }
}
