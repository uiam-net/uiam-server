package net.uiam.authz.service.impl

import net.uiam.authz.domain.entity.PermissionEntity
import net.uiam.authz.domain.enums.DataScopeEnum
import net.uiam.authz.domain.enums.PermissionCategoryEnum
import net.uiam.authz.domain.enums.SpecialRoleEnum
import net.uiam.authz.domain.resp.DataScopeResult
import net.uiam.authz.domain.resp.PermissionResp
import net.uiam.authz.domain.resp.RoleResp
import net.uiam.authz.service.IPermissionService
import net.uiam.authz.repository.PermissionRepository
import net.uiam.authz.repository.RoleDataPermissionRepository
import net.uiam.authz.repository.SubjectRoleRepository
import net.uiam.core.context.RequestContext
import net.uiam.core.repository.SpaceRepository
import net.uiam.core.service.system.ITenantQueryService
import net.uiam.dept.service.IOrgDataScopeResolver
import org.slf4j.LoggerFactory
import org.springframework.cache.annotation.Cacheable
import org.springframework.stereotype.Service

/**
 * 权限服务实现
 *
 * @author UIAM Team
 * @since 1.0.0
 */
@Service
open class PermissionServiceImpl(
    private val subjectRoleRepository: SubjectRoleRepository,
    private val permissionRepository: PermissionRepository,
    private val tenantQueryService: ITenantQueryService,
    private val spaceRepository: SpaceRepository,
    private val roleDataPermissionRepository: RoleDataPermissionRepository,
    private val orgDataScopeResolver: IOrgDataScopeResolver
) : IPermissionService {

    private val logger = LoggerFactory.getLogger(PermissionServiceImpl::class.java)

    // ========== 角色查询实现 ==========

    @Cacheable(value = ["user:roles"], key = "#userId")
    override fun getUserEffectiveRoles(userId: Long): List<RoleResp> {
        logger.debug("获取用户有效角色: userId={}", userId)

        // 查询所有有效角色（直接分配 + 组织继承）
        val roleEntities = subjectRoleRepository.selectAllEffectiveRoles(userId)
        val dataPerms = roleDataPermissionRepository.findByRoleIds(roleEntities.mapNotNull { it.id })

        // 转换为 RoleResp
        val roles = roleEntities.map { entity ->
            val dataPerm = entity.id?.let { dataPerms[it] }
            RoleResp(
                id = entity.uuid ?: throw IllegalStateException("角色UUID为空: ${entity.id ?: "unknown"}"),
                internalId = entity.id,
                tenantId = entity.tenantId?.let { tenantQueryService.getById(it)?.id },
                internalTenantId = entity.tenantId,
                name = entity.name,
                code = entity.code,
                type = if (entity.isBuiltin) "BUILTIN" else "CUSTOM",
                level = entity.level,
                allPermissionsScope = entity.allPermissionsScope,
                status = if (entity.isBuiltin) 1 else 0,
                sort = 0,
                dataScope = dataPerm?.toScopeEnum(),
                dataScopeOrgIds = dataPerm
                    ?.let { roleDataPermissionRepository.decodeOrgUuids(it) }
                    ?.takeIf { it.isNotEmpty() },
                    isDefault = false,
                isBuiltin = entity.isBuiltin,
                description = entity.description,
                remark = null,
                createdAt = entity.createdAt
            )
        }

        logger.debug("用户有效角色: userId={}, roles={}", userId, roles.map { it.code })
        return roles
    }

    // ========== 数据权限实现 ==========

    /**
     * 计算用户数据范围（角色配置合并，多角色取最宽）。
     *
     * 数据来源：authz_role_data_permissions 通用档（resource_type='*'）。
     * - scope 驱动角色（system/tenant/space）→ ALL；
     * - 角色均未配置数据范围 → 按存量语义返回 ALL（dataScope=1 时代的可见面，避免存量租户静默收窄）；
     * - DEPT_ONLY / DEPT_AND_SUB：经 [IOrgDataScopeResolver] 解析用户主组织（子树用物化路径展开）；
     *   无主组织或组织已删时降级 SELF；
     * - CUSTOM：合并各角色自定义组织 uuid 集，空集降级 SELF。
     *
     * 缓存：@Cacheable("user:dataScope")，key 仅 userId（与 user:roles 同形）；角色/组织调整
     * 由 [net.uiam.authz.service.PermissionCacheManagementService.evictAll] 失效。
     */
    @Cacheable(value = ["user:dataScope"], key = "#userId")
    override fun getUserDataScope(userId: Long): DataScopeResult {
        logger.debug("getUserDataScope 开始: userId={}", userId)

        val roles = getUserEffectiveRoles(userId)
        if (roles.isEmpty()) {
            logger.debug("用户无角色，返回仅本人数据权限: userId={}", userId)
            return DataScopeResult.self(userId)
        }

        // 规定：scope 驱动的角色拥有全部数据权限
        if (roles.any { it.hasScope() }) {
            logger.debug("scope 角色命中，返回全部数据权限: userId={}", userId)
            return DataScopeResult.all()
        }

        val roleIds = roles.mapNotNull { it.internalId }
        val permsByRole = roleDataPermissionRepository.findByRoleIds(roleIds)
        val configured = roles.mapNotNull { r -> r.internalId?.let { permsByRole[it] } }
        val scopes = configured.mapNotNull { it.toScopeEnum() }

        if (scopes.isEmpty()) {
            logger.debug("角色均未配置数据范围，按存量语义返回全部: userId={}", userId)
            return DataScopeResult.all()
        }

        return when (mergeDataScopes(scopes)) {
            DataScopeEnum.ALL -> DataScopeResult.all()

            DataScopeEnum.SELF -> DataScopeResult.self(userId)

            DataScopeEnum.DEPT_ONLY -> {
                val primaryOrg = resolvePrimaryOrg(userId) ?: return degradedToSelf(userId, "DEPT_ONLY 无主组织")
                DataScopeResult(type = DataScopeEnum.DEPT_ONLY, deptIds = listOf(primaryOrg), orgId = primaryOrg)
            }

            DataScopeEnum.DEPT_AND_SUB -> {
                val primaryOrg = resolvePrimaryOrg(userId) ?: return degradedToSelf(userId, "DEPT_AND_SUB 无主组织")
                val subtree = orgDataScopeResolver.expandSubtreeUuids(primaryOrg)
                if (subtree.isEmpty()) {
                    degradedToSelf(userId, "DEPT_AND_SUB 子树展开为空: orgUuid=$primaryOrg")
                } else {
                    DataScopeResult(
                        type = DataScopeEnum.DEPT_AND_SUB,
                        deptIds = subtree.toList(),
                        orgId = primaryOrg
                    )
                }
            }

            DataScopeEnum.CUSTOM -> {
                val orgUuids = configured
                    .filter { it.toScopeEnum() == DataScopeEnum.CUSTOM }
                    .flatMap { roleDataPermissionRepository.decodeOrgUuids(it) }
                    .distinct()
                if (orgUuids.isEmpty()) {
                    degradedToSelf(userId, "CUSTOM 组织列表为空")
                } else {
                    DataScopeResult(type = DataScopeEnum.CUSTOM, deptIds = orgUuids)
                }
            }
        }
    }

    private fun resolvePrimaryOrg(userId: Long): String? {
        return runCatching { orgDataScopeResolver.findPrimaryOrgUuid(userId, RequestContext.getSpaceId()) }
            .onFailure { logger.warn("查询用户主组织失败: userId={}", userId, it) }
            .getOrNull()
    }

    private fun degradedToSelf(userId: Long, reason: String): DataScopeResult {
        logger.warn("数据范围降级为仅本人: userId={}, reason={}", userId, reason)
        return DataScopeResult.self(userId)
    }

    // ========== 权限检查实现 ==========

    override fun hasRole(userId: Long, roleId: String): Boolean {
        logger.debug("检查用户角色: userId={}, roleId={}", userId, roleId)

        val roles = getUserEffectiveRoles(userId)
        return roles.any { it.id == roleId }
    }

    override fun hasAnyRole(userId: Long, roleIds: List<String>): Boolean {
        logger.debug("检查用户是否拥有任意角色: userId={}, roleIds={}", userId, roleIds)

        if (roleIds.isEmpty()) return false

        val roles = getUserEffectiveRoles(userId)
        val userRoleIds = roles.mapNotNull { it.id }.toSet()

        return roleIds.any { it in userRoleIds }
    }

    override fun hasRoleCode(userId: Long, roleCode: String): Boolean {
        logger.debug("检查用户角色代码: userId={}, roleCode={}", userId, roleCode)

        val roles = getUserEffectiveRoles(userId)
        return roles.any { !it.code.isNullOrBlank() && it.code == roleCode }
    }

    override fun hasAnyRoleCode(userId: Long, roleCodes: List<String>): Boolean {
        logger.debug("检查用户是否拥有任意角色代码: userId={}, roleCodes={}", userId, roleCodes)

        if (roleCodes.isEmpty()) return false

        val roles = getUserEffectiveRoles(userId)
        val userRoleCodes = roles.mapNotNull { it.code }.toSet()

        return roleCodes.any { it in userRoleCodes }
    }

    // ========== 数据权限合并实现 ==========

    // @Cacheable(value = ["user:permissions"], key = "#userId")
    override fun getUserPermissions(userId: Long): List<PermissionResp> {
        // 先查询用户的所有角色
        val userRoles = getUserEffectiveRoles(userId)

        // 基于 scope 获取最高权限范围（system > tenant > space）
        val scopeRoles = userRoles.filter { !it.allPermissionsScope.isNullOrBlank() }
        val nonScopeRoles = userRoles.filter { it.allPermissionsScope.isNullOrBlank() }

        val highestScope = scopeRoles.mapNotNull { it.allPermissionsScope }
            .maxByOrNull { SpecialRoleEnum.scopeOrder(it) }

        // 1. scope 驱动的权限（取最高 scope 对应的 category 权限）
        //
        // findAllActive 是跨租户全局目录（含所有租户的自定义权限），scope 展开必须按
        // 租户边界收口：tenant_id=0 平台基线种子 + 当前租户自定义，其他租户一律排除
        // （与 getPermissionTree 的边界语义一致；无租户上下文时仅基线）。
        // 运行时锚定 2026-09-08 实锉：不过滤会让 A 租户管理员看到 B 租户的权限。
        val ctxTenantId = net.uiam.core.context.RequestContext.getTenantId()
        val withinTenantBoundary: (PermissionEntity) -> Boolean = { perm ->
            perm.tenantId == 0L || (ctxTenantId != null && perm.tenantId == ctxTenantId)
        }
        val scopePermissions = when (highestScope) {
            "system" -> permissionRepository.findAllActive()
            "tenant" -> permissionRepository.findAllActive().filter {
                it.category != PermissionCategoryEnum.SYSTEM.code && withinTenantBoundary(it)
            }
            "space" -> permissionRepository.findAllActive().filter {
                it.category == PermissionCategoryEnum.SPACE.code && withinTenantBoundary(it)
            }
            else -> emptyList()
        }

        // 2. 非 scope 角色的显式绑定权限（UNION）
        val explicitPermissions = if (nonScopeRoles.isNotEmpty()) {
            permissionRepository.findByDirectUserId(userId)
        } else {
            emptyList()
        }

        // 3. UNION 合并（去重）
        val permissionEntities = (scopePermissions + explicitPermissions).distinctBy { it.id }

        // 转换为 PermissionResp
        val permissions = permissionEntities.map(::toResp).distinctBy { it.id }

        logger.debug(
            "用户权限数量: userId={}, count={}, highestScope={}",
            userId, permissions.size, highestScope
        )
        return permissions
    }

    override fun mergeDataScopes(scopes: List<DataScopeEnum>): DataScopeEnum {
        if (scopes.isEmpty()) {
            return DataScopeEnum.SELF
        }

        // 返回最小level值（最大权限）
        return scopes.minByOrNull { it.level } ?: DataScopeEnum.SELF
    }

    override fun getPermissionTree(spaceId: Long?, tenantId: Long?): List<PermissionResp> {
        // 获取当前租户上下文（如果未提供）
        val currentTenantId = tenantId ?: net.uiam.core.context.RequestContext.getTenantId()
        val currentSpaceId = spaceId ?: net.uiam.core.context.RequestContext.getSpaceId()

        // 查询权限并根据租户和空间过滤
        val allPermissions = permissionRepository.findAllActive()

        val filteredPermissions = if (currentTenantId == 1L) {
            // 系统租户：返回所有权限（系统权限 + 所有租户权限）
            allPermissions
        } else {
            // 普通租户：返回全局基础权限（tenant_id=0）+ 本租户自定义权限，排除 system category
            val filtered = allPermissions.filter { perm ->
                // 1. 全局基础元数据（tenant_id = 0），所有租户可见
                // 2. 系统权限（is_system = true 或 tenant_id = 1）
                // 3. 本租户创建的权限（tenant_id = 当前租户ID）
                val isGlobalMetadata = perm.tenantId == 0L
                val isSystemPermission = perm.isSystem || perm.tenantId == 1L
                val isOwnPermission = perm.tenantId == currentTenantId
                val hasPermission = (isGlobalMetadata || isSystemPermission || isOwnPermission)
                    && perm.category != PermissionCategoryEnum.SYSTEM.code

                // 3. 如果提供了空间ID，检查权限是否属于该空间（如果权限表有 space_id 字段）
                val hasSpacePermission = if (currentSpaceId != null) {
                    // TODO: 权限表添加 space_id 字段后，取消注释下面的行
                    // perm.spaceId == currentSpaceId
                    true // 暂时返回所有符合条件的权限
                } else {
                    true
                }

                hasPermission && hasSpacePermission
            }
            filtered
        }

        // 转换为 PermissionResp
        val permissionRespList = filteredPermissions.map(::toResp)
        val tree = buildPermissionTree(permissionRespList)

        return tree
    }

    // ========== 辅助方法 ==========

    /**
     * 构建权限树
     *
     * 将扁平的权限列表转换为树形结构
     *
     * @param permissions 扁平权限列表
     * @return 树形权限列表
     */
    private fun buildPermissionTree(permissions: List<PermissionResp>): List<PermissionResp> {
        val permissionMap = mutableMapOf<String, PermissionResp>()
        permissions.forEach { permission ->
            val copy = permission.copy(children = mutableListOf())
            permission.id?.let { permissionMap[it] = copy }
        }

        val rootPermissions = mutableListOf<PermissionResp>()

        permissions.forEach { originalPermission ->
            val permission = originalPermission.id?.let { permissionMap[it] }
            val parentId = originalPermission.parentId
            if (parentId == null) {
                if (permission != null) {
                    rootPermissions.add(permission)
                }
            } else {
                val parent = permissionMap[parentId]
                if (parent != null && permission != null) {
                    parent.children?.add(permission)
                } else if (permission != null) {
                    rootPermissions.add(permission)
                }
            }
        }

        rootPermissions.sortBy { it.sortOrder }
        return rootPermissions
    }

    private fun toResp(entity: PermissionEntity): PermissionResp {
        return PermissionResp(
            id = entity.uuid ?: throw IllegalStateException("权限UUID为空: ${entity.id ?: "unknown"}"),
            internalId = entity.id,
            tenantId = entity.tenantId?.let { tenantQueryService.getById(it)?.id },
            internalTenantId = entity.tenantId,
            spaceId = entity.spaceId?.let { spaceRepository.findSpaceById(it)?.uuid },
            internalSpaceId = entity.spaceId,
            code = entity.code,
            name = entity.name,
            type = entity.type,
            category = entity.category,
            parentId = entity.parentId?.let { permissionRepository.findById(it)?.uuid },
            internalParentId = entity.parentId,
            path = entity.path,
            method = entity.method,
            description = entity.description,
            sortOrder = entity.sortOrder,
            status = entity.status,
            isSystem = entity.isSystem,
            childrenCount = 0,
            createdAt = entity.createdAt?.toLocalDateTime()
        )
    }
}
