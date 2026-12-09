package net.uiam.authz.service.bridge

import org.springframework.stereotype.Service
import net.uiam.authz.repository.RoleRepository
import net.uiam.core.service.authz.IRoleUuidResolver

/**
 * 角色 uuid ↔ 内部 id 解析服务实现
 *
 * 桥接 core-api 定义的 [IRoleUuidResolver] 接口，
 * 使用 authz 模块的 RoleRepository 查询角色（同 [UserRoleQueryServiceImpl] 先例）。
 *
 * 供 core-biz 的自定义字段角色权限覆盖行做 roleUuid 双向翻译；
 * core-biz 以可选依赖注入（Kotlin 默认参数 null），
 * authz 模块未装配时调用方 fail-closed。
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
@Service
class RoleUuidResolverImpl(
    private val roleRepository: RoleRepository
) : IRoleUuidResolver {

    override fun findRoleIdByUuid(tenantId: Long, roleUuid: String): Long? =
        roleRepository.findByUuid(roleUuid, tenantId)?.id

    override fun findRoleUuidsByRoleIds(tenantId: Long, roleIds: Collection<Long>): Map<Long, String> {
        if (roleIds.isEmpty()) {
            return emptyMap()
        }
        // findRolesByIds 的租户过滤依赖 RequestContext 拦截（andTenantIdIfScoped），
        // 这里再按显式 tenantId 过滤兜底，保证双维度校验不受上下文影响
        return roleRepository.findRolesByIds(roleIds.distinct())
            .filter { it.tenantId == tenantId }
            .mapNotNull { role ->
                val id = role.id ?: return@mapNotNull null
                val uuid = role.uuid ?: return@mapNotNull null
                id to uuid
            }
            .toMap()
    }
}
