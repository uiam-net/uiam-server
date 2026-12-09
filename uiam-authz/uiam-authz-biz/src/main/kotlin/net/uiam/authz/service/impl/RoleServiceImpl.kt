package net.uiam.authz.service.impl

import net.uiam.authz.domain.entity.RoleEntity
import net.uiam.authz.domain.entity.RolePermissionEntity
import net.uiam.authz.domain.entity.SubjectRoleEntity
import net.uiam.authz.domain.event.PrivilegeChangedEvent
import net.uiam.authz.domain.enums.DataScopeEnum
import net.uiam.authz.domain.enums.RoleSourceEnum
import net.uiam.authz.domain.enums.RoleTypeEnum
import net.uiam.authz.domain.enums.SubjectTypeEnum
import net.uiam.authz.domain.req.CreateRoleReq
import net.uiam.authz.domain.req.UpdateRoleReq
import net.uiam.authz.domain.resp.RoleResp
import net.uiam.authz.domain.resp.RoleStatistics
import net.uiam.authz.domain.entity.RoleDataPermissionEntity
import net.uiam.core.bridge.BridgeEntityChanged
import net.uiam.core.domain.enums.bridge.BridgeEntityType
import net.uiam.core.domain.enums.bridge.BridgeWritebackOperation
import net.uiam.core.bridge.IBridgeWritebackHook
import net.uiam.core.bridge.ISourceManagedGuard
import net.uiam.authz.repository.PermissionRepository
import net.uiam.authz.repository.RoleDataPermissionRepository
import net.uiam.authz.repository.RolePermissionRepository
import net.uiam.authz.repository.RoleRepository
import net.uiam.authz.repository.SubjectRoleRepository
import net.uiam.authz.search.RoleRsqlFilterAdapter
import net.uiam.authz.service.IPermissionService
import net.uiam.authz.service.IRoleService
import net.uiam.authz.service.PermissionCacheManagementService
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.search.MembershipRsqlFilterAdapter
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.rest.pagination.map
import net.uiam.core.exception.throwError
import net.uiam.core.repository.TenantRepository
import net.uiam.core.service.system.ITenantQueryService
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import org.jooq.Condition
import org.jooq.impl.DSL
import org.slf4j.LoggerFactory
import org.springframework.beans.factory.ObjectProvider
import org.springframework.context.ApplicationEventPublisher
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import java.time.OffsetDateTime

@Service
open class RoleServiceImpl(
    private val tenantRepository: TenantRepository,
    private val membershipRepository: MembershipRepository,
    private val snowflakeIdGenerator: SnowflakeIdGenerator,
    private val permissionService: IPermissionService,
    private val tenantQueryService: ITenantQueryService,
    private val roleRepository: RoleRepository,
    private val permissionRepository: PermissionRepository,
    private val subjectRoleRepository: SubjectRoleRepository,
    private val rolePermissionRepository: RolePermissionRepository,
    private val roleDataPermissionRepository: RoleDataPermissionRepository,
    private val permissionCacheManagementService: PermissionCacheManagementService,
    private val eventPublisher: ApplicationEventPublisher,
    // RBAC2 SoD：SSD 分配守卫（DSD 在 JWT authorities 组装侧过滤，不在此层）
    private val sodConstraintService: net.uiam.authz.engine.SodConstraintService,
    // legacy ERP sidecar bridge：源端托管只读锁 + 回写钩子（Task 10 落实现）；可空以便裁剪部署与单测构造
    private val sourceManagedGuard: ISourceManagedGuard? = null,
    private val writebackHook: ObjectProvider<IBridgeWritebackHook>? = null
) : IRoleService {

    private val logger = LoggerFactory.getLogger(RoleServiceImpl::class.java)

    /**
     * 特权变更事件发布（privilege-anomaly P15，沿 AccountLockoutEvent 的 runCatching 解耦）：
     * 事件消费侧异常/不可用绝不影响赋权主流程。
     */
    private fun publishPrivilegeChange(
        changeType: String,
        targetType: String,
        targetId: Long,
        targetUsername: String? = null,
        roleId: Long? = null,
        roleCode: String? = null,
        permissionCount: Int = 1,
        tenantId: Long? = null
    ) {
        runCatching {
            eventPublisher.publishEvent(
                PrivilegeChangedEvent(
                    changeType = changeType,
                    operatorId = RequestContext.getUserId(),
                    operatorUsername = RequestContext.getUsername().ifBlank { null },
                    targetType = targetType,
                    targetId = targetId,
                    targetUsername = targetUsername,
                    roleId = roleId,
                    roleCode = roleCode,
                    permissionCount = permissionCount,
                    tenantId = tenantId
                )
            )
        }.onFailure {
            logger.warn("特权变更事件发布失败: changeType={}, targetId={}, err={}", changeType, targetId, it.message)
        }
    }

    // ========== 回写事件（legacy ERP sidecar bridge） ==========

    /**
     * ROLE_ASSIGNMENT upsert 回写（assignToUserWithExpiry 漏斗，insert 成功后投递；
     * 仅 USER 主体——machine 变体不回写）。载荷为内存 map（wire 键名），只投递不落库不落日志。
     */
    private fun publishAssignmentUpsert(
        role: RoleEntity,
        subjectRole: SubjectRoleEntity,
        membership: MembershipEntity?,
        spaceId: Long?,
        userId: Long
    ) {
        if (subjectRole.subjectType != SubjectTypeEnum.USER) return
        val tenantId = role.tenantId ?: return
        val internalId = subjectRole.id ?: return
        runCatching {
            writebackHook?.ifAvailable?.onEntityChanged(
                BridgeEntityChanged(
                    entityType = BridgeEntityType.ROLE_ASSIGNMENT,
                    operation = BridgeWritebackOperation.UPSERT,
                    tenantId = tenantId,
                    spaceId = spaceId,
                    internalId = internalId,
                    payload = buildMap {
                        put("username", membership?.username)
                        membership?.externalId?.let { put("user_external_id", it) }
                        put("role_code", role.code)
                    },
                    subjectMembershipId = userId
                )
            )
        }.onFailure {
            logger.warn("role_assignment 回写事件投递失败（不影响主流程）: internalId={}, err={}", internalId, it.message)
        }
    }

    /**
     * ROLE_ASSIGNMENT delete 回写（removeFromUser / replaceUserRoles 删除分支，删除成功后投递）。
     */
    private fun publishAssignmentDelete(
        roleId: Long,
        rowId: Long?,
        membership: MembershipEntity?,
        spaceId: Long?,
        userId: Long
    ) {
        val tenantId = membership?.tenantId ?: return
        val internalId = rowId ?: return
        runCatching {
            writebackHook?.ifAvailable?.onEntityChanged(
                BridgeEntityChanged(
                    entityType = BridgeEntityType.ROLE_ASSIGNMENT,
                    operation = BridgeWritebackOperation.DELETE,
                    tenantId = tenantId,
                    spaceId = spaceId,
                    internalId = internalId,
                    payload = buildMap {
                        put("username", membership.username)
                        membership.externalId?.let { put("user_external_id", it) }
                        put("role_code", roleRepository.findById(roleId)?.code)
                    },
                    subjectMembershipId = userId
                )
            )
        }.onFailure {
            logger.warn("role_assignment 回写事件投递失败（不影响主流程）: internalId={}, err={}", internalId, it.message)
        }
    }

    // ========== scope helpers ==========

    private fun resolveMaxScope(): String {
        val authorities = org.springframework.security.core.context.SecurityContextHolder
            .getContext()?.authentication?.authorities ?: return "system"
        return when {
            authorities.any { it.authority == "ROLE_system_admin" } -> "system"
            authorities.any { it.authority == "ROLE_tenant_admin" } -> "tenant"
            authorities.any { it.authority == "ROLE_space_admin" } -> "space"
            else -> "tenant"
        }
    }

    private fun scopeVisibilityCondition(): Condition {
        val maxScope = resolveMaxScope()
        logger.debug("角色可见性过滤: maxScope={}", maxScope)
        val scopeField = roleRepository.simpleAllPermissionsScopeField
        return when (maxScope) {
            "system" -> DSL.trueCondition()
            "tenant" -> scopeField.isNull.or(scopeField.ne("system"))
            "space" -> scopeField.isNull.or(scopeField.eq("space"))
            else -> scopeField.isNull.or(scopeField.ne("system"))
        }
    }

    // ========== CRUD ==========

    @Transactional
    override fun create(request: CreateRoleReq): RoleResp {
        logger.info("创建角色: tenantId={}, code={}, name={}, type={}", request.tenantId, request.code, request.name, request.type)

        val tenant = request.tenantId?.let { tenantRepository.findTenantById(it) }
        val isSystemTenant = tenant?.isSystemTenant() ?: run {
            logger.warn("无法获取租户类型，使用ID判断: tenantId={}", request.tenantId)
            request.tenantId == 1L
        }

        val roleType = RoleTypeEnum.fromCode(request.type) ?: RoleTypeEnum.CUSTOM
        val requestedIsBuiltin = roleType.isBuiltin()
        val isSystemLevelBuiltin = requestedIsBuiltin

        if (isSystemLevelBuiltin && !isSystemTenant) {
            logger.warn("普通租户尝试创建系统级内置角色: tenantId={}, name={}, code={}", request.tenantId, request.name, request.code)
            throwError(ErrorCodeEnum.ACCESS_DENIED, "普通租户不能创建系统级内置角色")
        }

        if (!request.code.isNullOrBlank()) {
            val existing = getByCode(request.tenantId!!, request.code!!)
            if (existing != null) {
                throwError(ErrorCodeEnum.VALIDATION_ERROR, "角色代码已存在: ${request.code}")
            }
        }

        val now = OffsetDateTime.now()
        val entity = RoleEntity(
            id = snowflakeIdGenerator.nextId(),
            uuid = UuidUtils.generateV7(),
            tenantId = request.tenantId,
            code = request.code,
            name = request.name,
            description = request.description,
            type = roleType.code,
            parentRoleId = resolveParentRoleIdOrThrow(request.parentRoleUuid),
            maxMembers = validateMaxMembersOrThrow(request.maxMembers),
            allPermissionsScope = request.allPermissionsScope,
            isBuiltin = requestedIsBuiltin && isSystemTenant,
            createdAt = now,
            updatedAt = now
        )
        roleRepository.insert(entity)

        // 数据范围落库（authz_role_data_permissions 通用档；null 视为缺省 ALL）
        persistDataScope(entity.id!!, entity.tenantId, request.dataScope ?: DataScopeEnum.ALL, request.dataScopeOrgIds)

        logger.info("角色创建成功: id={}, type={}, isBuiltin={}", entity.id, entity.type, entity.isBuiltin)
        return toResp(entity)
    }

    @Transactional
    override fun update(request: UpdateRoleReq): RoleResp {
        logger.info("更新角色: id={}, name={}", request.id, request.name)

        val id = request.id
        val existingEntity = roleRepository.findById(id)
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "角色不存在: id")

        // legacy ERP sidecar bridge：源端托管角色只读（同步管线自身经 BridgeSyncContext 放行）
        sourceManagedGuard?.assertWritable(BridgeEntityType.ROLE, listOf(id))

        assertRoleMutable(existingEntity, request.code)

        val requestedCode = request.code?.takeIf { it.isNotBlank() }
        if (requestedCode != null && requestedCode != existingEntity.code) {
            val existingTenantId = existingEntity.tenantId
                ?: throw IllegalStateException("角色租户ID为空: $id")
            val duplicate = roleRepository.findByCode(existingTenantId, requestedCode, id)
            if (duplicate != null) {
                throwError(ErrorCodeEnum.VALIDATION_ERROR, "角色代码已存在: $requestedCode")
            }
        }

        val parentRoleId = resolveParentRoleIdOrThrow(request.parentRoleUuid, selfId = id)
        val parentChanged = parentRoleId != existingEntity.parentRoleId

        existingEntity.code = request.code
        existingEntity.name = request.name
        existingEntity.description = request.description
        existingEntity.parentRoleId = parentRoleId
        existingEntity.maxMembers = validateMaxMembersOrThrow(request.maxMembers)
        existingEntity.updatedAt = OffsetDateTime.now()
        roleRepository.update(existingEntity)

        // 数据范围三态：缺省 null=保持不变；提供则整体替换（custom 的组织列表随之生效）
        var dataScopeChanged = false
        val requestedScope = request.dataScope
        if (requestedScope != null) {
            persistDataScope(id, existingEntity.tenantId, requestedScope, request.dataScopeOrgIds)
            dataScopeChanged = true
        }

        if (parentChanged || dataScopeChanged) {
            // 父链/数据范围变更影响该角色全部持有者的继承权限与数据范围——全量失效权限缓存
            permissionCacheManagementService.evictAll()
        }

        logger.info("角色更新成功: id={}", id)
        return toResp(existingEntity)
    }

    @Transactional
    override fun updateStatus(id: Long, status: Int): RoleResp {
        logger.info("更新角色状态: id={}, status={}", id, status)

        val existingEntity = roleRepository.findById(id)
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "角色不存在: id")

        // legacy ERP sidecar bridge：源端托管角色只读（同步管线自身经 BridgeSyncContext 放行）
        sourceManagedGuard?.assertWritable(BridgeEntityType.ROLE, listOf(id))

        assertRoleMutable(existingEntity)

        // 幂等：状态未变不写库、不失效权限缓存
        if (existingEntity.status == status) {
            return toResp(existingEntity)
        }

        val updated = existingEntity.copy(status = status, updatedAt = OffsetDateTime.now())
        roleRepository.update(updated)

        // 角色启停影响该角色全部持有者的有效权限——全量失效权限缓存（口径同 update 的语义性变更）
        permissionCacheManagementService.evictAll()

        logger.info("角色状态更新成功: id={}, status={}", id, status)
        return toResp(updated)
    }

    /**
     * 特殊角色/内置角色的可改性守卫（update / updateStatus 共用）。
     *
     * - `system_admin` / `tenant_admin` 一律不可改；
     * - 内置角色仅系统租户可改（租户类型查不到时按 tenantId == 1 兜底，与既有口径一致）；
     * - [requestedCode] 非空且与现 code 不同 → 系统角色代码不可改（仅 update 的改名路径传入）。
     */
    private fun assertRoleMutable(existing: RoleEntity, requestedCode: String? = null) {
        val id = existing.id
        if (!existing.code.isNullOrBlank()) {
            val specialRoles = listOf("system_admin", "tenant_admin")
            if (existing.code in specialRoles) {
                logger.warn("尝试修改系统特殊角色: roleId={}, code={}", id, existing.code)
                throwError(ErrorCodeEnum.OPERATION_NOT_ALLOWED, "系统特殊角色 [${existing.code}] 不允许修改")
            }
        }

        if (existing.isBuiltin) {
            val tenant = existing.tenantId?.let { tenantRepository.findTenantById(it) }
            val isSystemTenant = tenant?.isSystemTenant() ?: run {
                logger.warn("无法获取租户类型，使用ID判断: tenantId={}", existing.tenantId)
                existing.tenantId == 1L
            }

            if (!isSystemTenant) {
                logger.warn("普通租户尝试修改系统角色: roleId={}, tenantId={}", id, existing.tenantId)
                throwError(ErrorCodeEnum.ACCESS_DENIED, "系统角色只能由系统租户修改")
            }

            if (!requestedCode.isNullOrBlank() && requestedCode != existing.code) {
                logger.warn("尝试修改系统角色代码: roleId={}, oldCode={}, newCode={}", id, existing.code, requestedCode)
                throwError(ErrorCodeEnum.OPERATION_NOT_ALLOWED, "系统角色的代码不允许修改")
            }
        }
    }

    @Transactional
    override fun delete(id: Long): Boolean {
        logger.info("删除角色: id={}", id)

        val role = getById(id) ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "角色不存在: id")

        // legacy ERP sidecar bridge：源端托管角色只读（同步管线自身经 BridgeSyncContext 放行）
        sourceManagedGuard?.assertWritable(BridgeEntityType.ROLE, listOf(id))

        if (!role.code.isNullOrBlank()) {
            val specialRoles = listOf("system_admin", "tenant_admin")
            if (role.code in specialRoles) {
                logger.warn("尝试删除系统特殊角色: roleId={}, code={}", id, role.code)
                throwError(ErrorCodeEnum.VALIDATION_ERROR, "系统特殊角色 [${role.code}] 不允许删除")
            }
        }

        if (role.type == "builtin") {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "内置角色不允许删除")
        }

        // P1 修复 under-count：原 selectUsersByRole 只数 USER，漏掉 MACHINE 持有者，
        // 导致仍被服务账号使用的角色被误删。改用 countDirectSubjectsByRole（USER + MACHINE）。
        val subjectsCount = subjectRoleRepository.countDirectSubjectsByRole(id)
        if (subjectsCount > 0) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "角色下还有 $subjectsCount 个主体（用户/机器），无法删除")
        }

        val orgsCount = subjectRoleRepository.selectOrganizationsByRole(id).size
        if (orgsCount > 0) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "角色还关联了 $orgsCount 个组织，无法删除")
        }

        // RBAC1：仍有子角色挂靠时拒绝删除（先改子角色父级或删除子角色），避免静默断链
        val childrenCount = roleRepository.countDirectChildren(id)
        if (childrenCount > 0) {
            throwError(ErrorCodeEnum.ROLE_HAS_CHILDREN, "角色还有 $childrenCount 个子角色，无法删除（先调整子角色的父级）")
        }

        val entity = roleRepository.findById(id) ?: return false
        entity.deletedAt = OffsetDateTime.now()
        entity.updatedAt = entity.deletedAt
        roleRepository.update(entity)

        // 数据权限配置随角色级联清理（角色已软删，配置行硬删避免悬挂）
        roleDataPermissionRepository.deleteByRoleId(id)

        return true
    }

    override fun getByCode(tenantId: Long, code: String): RoleResp? {
        val entity = roleRepository.findByCode(tenantId, code)
        return entity?.let { toResp(it) }
    }

    override fun getById(id: Long): RoleResp? {
        val entity = roleRepository.findById(id)
        return entity?.let { toResp(it) }
    }

    override fun getByUuid(uuid: String): RoleResp? {
        val entity = resolveRoleEntity(uuid) ?: return null
        return toResp(entity)
    }

    override fun page(current: Long, size: Long, tenantId: Long?, spaceId: Long?, name: String?): PageResult<RoleResp> {
        if (tenantId == null) {
            logger.error("角色查询失败：tenantId 不能为 null")
            throw IllegalArgumentException("租户ID不能为空")
        }

        val conditions = mutableListOf<Condition>(
            roleRepository.simpleDeletedAtField.isNull,
            roleRepository.simpleTenantIdField.eq(tenantId).or(roleRepository.simpleTenantIdField.eq(0L)),
            scopeVisibilityCondition()
        )

        if (spaceId != null) {
            logger.info("空间级角色过滤: spaceId={}", spaceId)
        }

        if (!name.isNullOrBlank()) {
            conditions += roleRepository.simpleNameField.like("%${name.trim()}%")
        }

        val condition = conditions.fold(DSL.trueCondition(), Condition::and)
        return roleRepository.page(condition, current, size).map(::toResp)
    }

    override fun pageByFilter(
        tenantId: Long,
        spaceId: Long?,
        filter: String?,
        q: String?,
        sort: String?,
        pageNum: Long,
        pageSize: Long
    ): PageResult<RoleResp> {
        logger.info("分页查询角色(rsql): tenantId={}, spaceId={}, page={}, size={}", tenantId, spaceId, pageNum, pageSize)

        // filter/q 编译为 DB 侧谓词；tenant + 软删 + 可见性门禁基线由服务/仓储层强制追加
        val extra = listOfNotNull(
            RoleRsqlFilterAdapter.parse(filter),
            RoleRsqlFilterAdapter.keyword(q)
        ).reduceOrNull { acc, next -> acc.and(next) }

        return roleRepository.pageRolesByFilter(
            tenantId = tenantId,
            visibilityCondition = scopeVisibilityCondition(),
            extraCondition = extra,
            orderBy = RoleRsqlFilterAdapter.sort(sort),
            pageNum = pageNum,
            pageSize = pageSize
        ).let { page ->
            // 批量解析父角色 uuid / 数据权限配置（§9.2：批量 IN 避免 N+1）
            val parentUuids = roleRepository.findRolesByIdsForBinding(
                page.data.mapNotNull { it.parentRoleId }.distinct()
            ).mapNotNull { role -> role.id?.let { it to role.uuid } }.toMap()
            val dataPerms = roleDataPermissionRepository.findByRoleIds(page.data.mapNotNull { it.id })
            page.map { toResp(it, parentUuids, dataPerms) }
        }
    }

    override fun list(tenantId: Long?): List<RoleResp> {
        val conditions = mutableListOf<Condition>(roleRepository.simpleDeletedAtField.isNull)

        if (tenantId != null) {
            conditions += roleRepository.simpleTenantIdField.eq(tenantId).or(roleRepository.simpleTenantIdField.eq(0L))
            conditions += scopeVisibilityCondition()
        }

        val entities = roleRepository.list(conditions.fold(DSL.trueCondition(), Condition::and))
        return entities.map { toResp(it) }
    }

    // ========== 角色分配 ==========

    @Transactional
    override fun assignToUser(userId: Long, roleId: Long, createdBy: Long, spaceId: Long?): Boolean =
        assignToUserWithExpiry(userId, roleId, createdBy, spaceId, expiresAt = null)

    @Transactional
    override fun assignToUserWithExpiry(
        userId: Long,
        roleId: Long,
        createdBy: Long,
        spaceId: Long?,
        expiresAt: OffsetDateTime?
    ): Boolean {
        logger.info("给用户分配角色: userId={}, roleId={}, spaceId={}, expiresAt={}", userId, roleId, spaceId, expiresAt)

        // 分配路径允许绑定 tenant_id=0 内置全局角色（bootstrap/控制台绑内置角色是既有模式）
        val role = roleRepository.findByIdForBinding(roleId)
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "角色不存在: $roleId")

        val exists = subjectRoleRepository.checkUserHasRole(userId, roleId, spaceId) > 0
        if (exists) {
            logger.warn("用户已拥有该角色: userId={}, roleId={}, spaceId={}", userId, roleId, spaceId)
            return false
        }

        val now = OffsetDateTime.now()
        val membership = loadMemberships(listOf(userId))[userId]
        val subjectTenantId = membership?.tenantId
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "用户成员关系不存在: $userId")
        // RBAC2 SSD：新角色与主体现有生效角色互斥则拒绝（事务回滚）
        sodConstraintService.assertSsdAllowed(userId, role, subjectTenantId)
        // RBAC2 基数：直接持有数 + 1 将超上限则拒绝
        sodConstraintService.assertRoleCardinalityAllowed(role, 1)
        val subjectRole = SubjectRoleEntity()
        subjectRole.id = snowflakeIdGenerator.nextId()
        subjectRole.uuid = UuidUtils.generateV7()
        subjectRole.tenantId = subjectTenantId
        subjectRole.subjectType = SubjectTypeEnum.USER
        subjectRole.subjectId = userId
        subjectRole.roleId = roleId
        subjectRole.sourceType = RoleSourceEnum.DIRECT
        subjectRole.userId = userId
        subjectRole.spaceId = spaceId
        subjectRole.expiresAt = expiresAt
        subjectRole.createdAt = now
        subjectRole.updatedAt = now
        subjectRole.createdBy = createdBy

        val inserted = subjectRoleRepository.insert(subjectRole) > 0
        if (inserted) {
            permissionCacheManagementService.evictUser(userId)
            publishPrivilegeChange(
                changeType = "GRANT_ROLE",
                targetType = "USER",
                targetId = userId,
                targetUsername = membership?.username,
                roleId = roleId,
                roleCode = role.code,
                tenantId = subjectTenantId
            )
            // legacy ERP sidecar bridge：role_assignment upsert 回写（仅 USER 主体；钩子缺席/失败不影响主流程）
            publishAssignmentUpsert(role, subjectRole, membership, spaceId, userId)
        }
        return inserted
    }

    @Transactional
    override fun revokeExpiredSubjectRoles(): Int {
        val expired = subjectRoleRepository.findExpiredBindings(java.time.LocalDateTime.now())
        var count = 0
        for (binding in expired) {
            val id = binding.id ?: continue
            if (subjectRoleRepository.deleteById(id) > 0) {
                count++
                binding.subjectId?.let { permissionCacheManagementService.evictUser(it) }
            }
        }
        if (count > 0) {
            logger.info("已自动回收过期 JIT 角色绑定数量={}", count)
        }
        return count
    }

    @Transactional
    override fun removeFromUser(userId: Long, roleId: Long, spaceId: Long?): Boolean {
        logger.info("移除用户角色: userId={}, roleId={}, spaceId={}", userId, roleId, spaceId)

        // legacy ERP sidecar bridge：源端托管分配行只读（锁在 authz_subject_roles.id 上；
        // 行不存在时 ids 为空，守卫自动放行走 delete 的未命中路径）
        val assignmentRowIds = subjectRoleRepository.findDirectAssignmentRowIds(userId, spaceId)
        sourceManagedGuard?.assertWritable(
            BridgeEntityType.ROLE_ASSIGNMENT,
            listOfNotNull(assignmentRowIds[roleId])
        )

        val deleted = subjectRoleRepository.deleteBySubjectAndRole(
            subjectType = SubjectTypeEnum.USER,
            subjectId = userId,
            roleId = roleId,
            sourceType = RoleSourceEnum.DIRECT.name,
            sourceOrgId = null,
            spaceId = spaceId
        )

        if (deleted > 0) {
            permissionCacheManagementService.evictUser(userId)
            publishPrivilegeChange(
                changeType = "REVOKE_ROLE",
                targetType = "USER",
                targetId = userId,
                roleId = roleId
            )
            // legacy ERP sidecar bridge：role_assignment delete 回写（钩子缺席/失败不影响主流程）
            publishAssignmentDelete(
                roleId = roleId,
                rowId = assignmentRowIds[roleId],
                membership = loadMemberships(listOf(userId))[userId],
                spaceId = spaceId,
                userId = userId
            )
        }
        return deleted > 0
    }

    @Transactional
    override fun batchAssignToUsers(userIds: List<String>, roleId: Long, createdBy: Long, spaceId: Long?): Int {
        logger.info("批量分配角色: userIds.size={}, roleId={}, spaceId={}", userIds.size, roleId, spaceId)

        // 分配路径允许绑定 tenant_id=0 内置全局角色（与 assignToUser 语义对齐）
        val role = roleRepository.findByIdForBinding(roleId)
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "角色不存在: roleId")

        val parsedUserIds = resolveMembershipIdsOrThrow(userIds)
        if (parsedUserIds.isEmpty()) {
            return 0
        }

        val subjectMemberships = loadMemberships(parsedUserIds)
        val subjectTenantIds = subjectMemberships.mapNotNull { (subjectId, membership) ->
            membership.tenantId?.let { subjectId to it }
        }.toMap()
        val now = OffsetDateTime.now()
        val subjectRoles = parsedUserIds.mapNotNull { userId ->
            val subjectTenantId = subjectTenantIds[userId]
            if (subjectTenantId == null) {
                logger.warn("跳过角色分配，未找到成员租户: userId={}, roleId={}", userId, roleId)
                return@mapNotNull null
            }

            // RBAC2 SSD：任一用户冲突整批失败（写库前校验，事务回滚）
            sodConstraintService.assertSsdAllowed(userId, role, subjectTenantId)

            SubjectRoleEntity().apply {
                id = snowflakeIdGenerator.nextId()
                uuid = UuidUtils.generateV7()
                tenantId = subjectTenantId
                subjectType = SubjectTypeEnum.USER
                subjectId = userId
                this.roleId = roleId
                sourceType = RoleSourceEnum.DIRECT
                this.userId = userId
                this.spaceId = spaceId
                createdAt = now
                updatedAt = now
                this.createdBy = createdBy
            }
        }

        if (subjectRoles.isEmpty()) {
            return 0
        }

        // RBAC2 基数：以实际将插入的新绑定数校验（写库前，事务回滚）
        sodConstraintService.assertRoleCardinalityAllowed(role, subjectRoles.size)

        val inserted = subjectRoleRepository.batchInsert(subjectRoles)
        if (inserted > 0) {
            permissionCacheManagementService.evictUsers(parsedUserIds)
            subjectRoles.forEach { subjectRole ->
                publishPrivilegeChange(
                    changeType = "GRANT_ROLE",
                    targetType = "USER",
                    targetId = subjectRole.userId ?: subjectRole.subjectId ?: return@forEach,
                    targetUsername = subjectMemberships[subjectRole.userId]?.username,
                    roleId = roleId,
                    tenantId = subjectRole.tenantId
                )
            }
        }
        return inserted
    }

    // ========== P1: 机器主体角色分配 ==========
    // 与 USER 系列对称，唯一区别是 subject_type = MACHINE。
    // subjectId / userId 均为服务账号的 membership id（resolveSubjectTenantId
    // 通过 membershipRepository 解析 tenant，服务账号是 membership 故适用）。

    @Transactional
    override fun assignToMachine(machineId: Long, roleId: Long, createdBy: Long, spaceId: Long?): Boolean =
        assignToMachineWithExpiry(machineId, roleId, createdBy, spaceId, null)

    @Transactional
    override fun assignToMachineWithExpiry(
        machineId: Long,
        roleId: Long,
        createdBy: Long,
        spaceId: Long?,
        expiresAt: OffsetDateTime?
    ): Boolean {
        logger.info("给机器主体分配角色: machineId={}, roleId={}, spaceId={}, expiresAt={}", machineId, roleId, spaceId, expiresAt)

        // 分配路径允许绑定 tenant_id=0 内置全局角色（如给 SA 绑 tenant_provisioner）
        val machineRole = roleRepository.findByIdForBinding(roleId)
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "角色不存在: $roleId")

        val exists = subjectRoleRepository.checkUserHasRole(machineId, roleId, spaceId) > 0
        if (exists) {
            logger.warn("机器主体已拥有该角色: machineId={}, roleId={}, spaceId={}", machineId, roleId, spaceId)
            return false
        }

        val now = OffsetDateTime.now(java.time.ZoneOffset.UTC)
        val subjectTenantId = resolveSubjectTenantId(machineId)
        // RBAC2 SSD：机器主体同样受职责分离约束（自动化流程的制衡同样有意义）
        sodConstraintService.assertSsdAllowed(machineId, machineRole, subjectTenantId)
        // RBAC2 基数：机器主体计入直接持有数
        sodConstraintService.assertRoleCardinalityAllowed(machineRole, 1)
        val subjectRole = SubjectRoleEntity()
        subjectRole.id = snowflakeIdGenerator.nextId()
        subjectRole.uuid = UuidUtils.generateV7()
        subjectRole.tenantId = subjectTenantId
        subjectRole.subjectType = SubjectTypeEnum.MACHINE
        subjectRole.subjectId = machineId
        subjectRole.roleId = roleId
        subjectRole.sourceType = RoleSourceEnum.DIRECT
        subjectRole.userId = machineId
        subjectRole.spaceId = spaceId
        subjectRole.expiresAt = expiresAt
        subjectRole.createdAt = now
        subjectRole.updatedAt = now
        subjectRole.createdBy = createdBy

        val inserted = subjectRoleRepository.insert(subjectRole) > 0
        if (inserted) {
            // 机器主体的角色缓存在 user:roles 下（subject id = SA membership id），变更后失效保证下一次 M2M 请求即时生效
            permissionCacheManagementService.evictUser(machineId)
        }
        return inserted
    }

    @Transactional
    override fun removeFromMachine(machineId: Long, roleId: Long, spaceId: Long?): Boolean {
        logger.info("移除机器主体角色: machineId={}, roleId={}, spaceId={}", machineId, roleId, spaceId)

        val deleted = subjectRoleRepository.deleteBySubjectAndRole(
            subjectType = SubjectTypeEnum.MACHINE,
            subjectId = machineId,
            roleId = roleId,
            sourceType = RoleSourceEnum.DIRECT.name,
            sourceOrgId = null,
            spaceId = spaceId
        )

        if (deleted > 0) {
            permissionCacheManagementService.evictUser(machineId)
        }
        return deleted > 0
    }

    @Transactional
    override fun batchAssignToMachines(machineIds: List<String>, roleId: Long, createdBy: Long, spaceId: Long?): Int {
        logger.info("批量给机器主体分配角色: machineIds.size={}, roleId={}, spaceId={}", machineIds.size, roleId, spaceId)

        // 分配路径允许绑定 tenant_id=0 内置全局角色（与 assignToMachine 语义对齐）
        val role = roleRepository.findByIdForBinding(roleId)
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "角色不存在: roleId")

        val parsedMachineIds = machineIds.mapNotNull { it.toLongOrNull() }
        if (parsedMachineIds.isEmpty()) {
            return 0
        }

        val subjectTenantIds = resolveSubjectTenantIds(parsedMachineIds)
        val now = OffsetDateTime.now()
        val subjectRoles = parsedMachineIds.mapNotNull { machineId ->
            val subjectTenantId = subjectTenantIds[machineId]
            if (subjectTenantId == null) {
                logger.warn("跳过机器角色分配，未找到成员租户: machineId={}, roleId={}", machineId, roleId)
                return@mapNotNull null
            }

            // RBAC2 SSD：机器主体同样受职责分离约束（与 assignToMachine 单体通道一致）
            sodConstraintService.assertSsdAllowed(machineId, role, subjectTenantId)

            SubjectRoleEntity().apply {
                id = snowflakeIdGenerator.nextId()
                uuid = UuidUtils.generateV7()
                tenantId = subjectTenantId
                subjectType = SubjectTypeEnum.MACHINE
                subjectId = machineId
                this.roleId = roleId
                sourceType = RoleSourceEnum.DIRECT
                this.userId = machineId
                this.spaceId = spaceId
                createdAt = now
                updatedAt = now
                this.createdBy = createdBy
            }
        }

        if (subjectRoles.isEmpty()) {
            return 0
        }

        // RBAC2 基数：以实际将插入的新绑定数校验（写库前，事务回滚）
        sodConstraintService.assertRoleCardinalityAllowed(role, subjectRoles.size)

        val inserted = subjectRoleRepository.batchInsert(subjectRoles)
        if (inserted > 0) {
            permissionCacheManagementService.evictUsers(parsedMachineIds)
        }
        return inserted
    }

    @Transactional
    override fun replaceUserRoles(userId: Long, roleIds: List<String>, createdBy: Long, spaceId: Long?) {
        logger.info("替换用户角色: userId={}, roleIds={}, spaceId={}", userId, roleIds, spaceId)

        // legacy ERP sidecar bridge：源端托管的分配行既不删也不重建，只替换 native 分配
        val assignmentRowIds = subjectRoleRepository.findDirectAssignmentRowIds(userId, spaceId)
        val managedRowIds = sourceManagedGuard
            ?.sourceManagedInternalIds(BridgeEntityType.ROLE_ASSIGNMENT, assignmentRowIds.values.toList())
            .orEmpty()
        val managedRoleIds = assignmentRowIds.filterValues { it in managedRowIds }.keys
        val membership = loadMemberships(listOf(userId))[userId]

        val currentRoles = subjectRoleRepository.selectDirectUserRoles(userId, spaceId)

        currentRoles.forEach { role ->
            val roleId = role.id ?: 0L
            if (roleId in managedRoleIds) return@forEach
            subjectRoleRepository.deleteBySubjectAndRole(
                subjectType = SubjectTypeEnum.USER,
                subjectId = userId,
                roleId = roleId,
                sourceType = RoleSourceEnum.DIRECT.name,
                sourceOrgId = null,
                spaceId = spaceId
            )
            publishPrivilegeChange(
                changeType = "REVOKE_ROLE",
                targetType = "USER",
                targetId = userId,
                roleId = roleId,
                roleCode = role.code
            )
            // legacy ERP sidecar bridge：role_assignment delete 回写（钩子缺席/失败不影响主流程）
            publishAssignmentDelete(
                roleId = roleId,
                rowId = assignmentRowIds[roleId],
                membership = membership,
                spaceId = spaceId,
                userId = userId
            )
        }

        roleIds.forEach { roleIdStr ->
            val roleId = resolveRoleInternalId(roleIdStr) ?: return@forEach
            if (roleId in managedRoleIds) return@forEach
            assignToUser(userId, roleId, createdBy, spaceId)
        }

        permissionCacheManagementService.evictUser(userId)
        logger.info("替换用户角色成功: userId={}, newRoleCount={}, spaceId={}", userId, roleIds.size, spaceId)
    }

    @Transactional
    override fun replaceMachineRoles(machineId: Long, roleIds: List<String>, createdBy: Long, spaceId: Long?) {
        logger.info("替换机器主体角色: machineId={}, roleIds={}, spaceId={}", machineId, roleIds, spaceId)

        // selectDirectUserRoles 匹配 USER+MACHINE 两类直接绑定；对服务账号主体，
        // 迁移期经用户端点写入的 USER 行与 MACHINE 行同属"该机器的直接角色"，一并清理
        val currentRoles = subjectRoleRepository.selectDirectUserRoles(machineId, spaceId)

        currentRoles.forEach { role ->
            subjectRoleRepository.deleteBySubjectAndRole(
                subjectType = SubjectTypeEnum.USER,
                subjectId = machineId,
                roleId = role.id ?: 0L,
                sourceType = RoleSourceEnum.DIRECT.name,
                sourceOrgId = null,
                spaceId = spaceId
            )
            subjectRoleRepository.deleteBySubjectAndRole(
                subjectType = SubjectTypeEnum.MACHINE,
                subjectId = machineId,
                roleId = role.id ?: 0L,
                sourceType = RoleSourceEnum.DIRECT.name,
                sourceOrgId = null,
                spaceId = spaceId
            )
        }

        roleIds.forEach { roleIdStr ->
            val roleId = resolveRoleInternalId(roleIdStr) ?: return@forEach
            assignToMachine(machineId, roleId, createdBy, spaceId)
        }

        permissionCacheManagementService.evictUser(machineId)
        logger.info("替换机器主体角色成功: machineId={}, newRoleCount={}, spaceId={}", machineId, roleIds.size, spaceId)
    }

    @Transactional
    override fun assignToOrganization(orgId: Long, roleId: Long, createdBy: Long): Boolean {
        logger.info("给组织分配角色: orgId={}, roleId={}", orgId, roleId)
        // 未实现能力走统一业务错误出口（501 not_implemented），不再抛 NotImplementedError
        throwError(ErrorCodeEnum.NOT_IMPLEMENTED, "组织角色分配功能待实现（需要User模块支持）")
    }

    // ========== 查询 ==========

    override fun getRolesByUser(userId: Long): List<RoleResp> {
        logger.info("查询用户的角色: userId={}", userId)
        return permissionService.getUserEffectiveRoles(userId)
    }

    override fun getUsersByRole(roleId: Long): List<String> {
        logger.info("查询角色下的用户: roleId={}", roleId)
        return subjectRoleRepository.selectUsersByRole(roleId).map { it.toString() }
    }

    override fun hasRole(userId: Long, roleId: Long): Boolean {
        val roleUuid = roleRepository.findById(roleId)?.uuid ?: return false
        return permissionService.hasRole(userId, roleUuid)
    }

    override fun hasAnyRole(userId: Long, roleIds: List<String>): Boolean {
        return permissionService.hasAnyRole(userId, roleIds)
    }

    override fun getStatistics(tenantId: Long, spaceId: Long?): RoleStatistics {
        logger.info("获取角色统计: tenantId={}, spaceId={}", tenantId, spaceId)
        val stats = RoleStatistics()

        if (spaceId != null) {
            logger.info("空间级角色统计过滤: spaceId={}", spaceId)
        }

        val total = roleRepository.countByTenant(tenantId)
        stats.total = total

        val byTypeMap = roleRepository.countByType(tenantId)
        stats.byType = byTypeMap.mapNotNull { entry ->
            val roleType = RoleTypeEnum.fromString(entry.key)
            if (roleType != null) roleType to entry.value.toInt() else null
        }.toMap()
        stats.builtinCount = stats.byType[RoleTypeEnum.BUILTIN] ?: 0
        stats.customCount = stats.byType[RoleTypeEnum.CUSTOM] ?: 0

        val activeCount = roleRepository.countActiveNonBuiltinByTenant(tenantId)
        stats.activeCount = activeCount
        stats.disabledCount = total - stats.activeCount

        logger.info("角色统计完成: tenantId={}, total={}", tenantId, stats.total)
        return stats
    }

    // ========== 权限分配 ==========

    @Transactional
    override fun assignPermissions(roleId: Long, permissionIds: List<String>, createdBy: Long?) {
        logger.info("为角色分配权限: roleId={}, permissionCount={}", roleId, permissionIds.size)

        val role = getById(roleId)
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "角色不存在: roleId")

        // legacy ERP sidecar bridge：源端托管角色只读（同步管线自身经 BridgeSyncContext 放行）
        sourceManagedGuard?.assertWritable(BridgeEntityType.ROLE, listOf(roleId))

        rolePermissionRepository.deleteByRoleId(roleId)

        val now = OffsetDateTime.now()
        val resolvedPermissionIds = resolvePermissionInternalIds(permissionIds)
        val rolePermissions = resolvedPermissionIds.map { permissionId ->
            RolePermissionEntity(
                id = snowflakeIdGenerator.nextId(),
                uuid = UuidUtils.generateV7(),
                tenantId = role.internalTenantId,
                roleId = roleId,
                permissionId = permissionId,
                createdBy = createdBy,
                createdAt = now
            )
        }

        rolePermissions.forEach { rolePermissionRepository.insert(it) }

        // 权限聚合变更影响该角色的全部持有者——全量失效权限缓存（transactionAware：提交后生效）
        permissionCacheManagementService.evictAll()
        publishPrivilegeChange(
            changeType = "GRANT_PERMISSION",
            targetType = "ROLE",
            targetId = roleId,
            roleId = roleId,
            roleCode = role.code,
            permissionCount = resolvedPermissionIds.size,
            tenantId = role.internalTenantId
        )
        logger.info("角色分配权限成功: roleId={}, permissionCount={}", roleId, permissionIds.size)
    }

    @Transactional
    override fun addUsersToRole(roleId: Long, userIds: List<String>): Int {
        if (userIds.isEmpty()) {
            return 0
        }

        // 评审 fix：解析失败的元素（如误传 uuid）整批 fail-fast——写库前校验，
        // 不再静默丢弃返回 0（否则调用方误以为分配成功）
        // §9.6 入参 uuid 化：user_ids 接受成员 uuid（兼容存量数字串），服务端解析内部 id
        val parsedUserIds = resolveMembershipIdsOrThrow(userIds)

        // 分配路径允许绑定 tenant_id=0 内置全局角色（与 assignToUser 语义对齐）
        val role = roleRepository.findByIdForBinding(roleId) ?: return 0

        val existingUserIds = subjectRoleRepository.findByRoleAndUserIds(roleId, parsedUserIds)
            .mapNotNull { it.userId }
            .toSet()

        val subjectMemberships = loadMemberships(parsedUserIds)
        val subjectTenantIds = subjectMemberships.mapNotNull { (subjectId, membership) ->
            membership.tenantId?.let { subjectId to it }
        }.toMap()
        val now = OffsetDateTime.now()
        val newEntities = parsedUserIds.mapNotNull { userIdLong ->
            if (existingUserIds.contains(userIdLong)) return@mapNotNull null

            val subjectTenantId = subjectTenantIds[userIdLong]
            if (subjectTenantId == null) {
                logger.warn("跳过角色加人，未找到成员租户: userId={}, roleId={}", userIdLong, roleId)
                return@mapNotNull null
            }

            // RBAC2 SSD：任一用户冲突整批失败（写库前校验，事务回滚）
            sodConstraintService.assertSsdAllowed(userIdLong, role, subjectTenantId)

            SubjectRoleEntity().apply {
                id = snowflakeIdGenerator.nextId()
                uuid = UuidUtils.generateV7()
                subjectType = SubjectTypeEnum.USER
                subjectId = userIdLong
                userId = userIdLong
                this.roleId = roleId
                sourceType = RoleSourceEnum.DIRECT
                tenantId = subjectTenantId
                createdAt = now
                updatedAt = now
            }
        }

        if (newEntities.isNotEmpty()) {
            // RBAC2 基数：以过滤既有持有者后的新绑定数校验
            sodConstraintService.assertRoleCardinalityAllowed(role, newEntities.size)
            subjectRoleRepository.batchInsert(newEntities)
            permissionCacheManagementService.evictUsers(newEntities.mapNotNull { it.userId })
            newEntities.forEach { entity ->
                val entityUserId = entity.userId ?: entity.subjectId ?: return@forEach
                publishPrivilegeChange(
                    changeType = "GRANT_ROLE",
                    targetType = "USER",
                    targetId = entityUserId,
                    targetUsername = subjectMemberships[entityUserId]?.username,
                    roleId = roleId,
                    roleCode = getById(roleId)?.code,
                    tenantId = entity.tenantId
                )
            }
        }

        logger.info("为角色添加用户: roleId={}, requested={}, added={}", roleId, userIds.size, newEntities.size)
        return newEntities.size
    }

    override fun removePermissions(roleId: Long, permissionIds: List<String>) {
        logger.info("移除角色权限: roleId={}, permissionCount={}", roleId, permissionIds.size)

        // legacy ERP sidecar bridge：源端托管角色只读（同步管线自身经 BridgeSyncContext 放行）
        sourceManagedGuard?.assertWritable(BridgeEntityType.ROLE, listOf(roleId))

        val resolvedPermissionIds = resolvePermissionInternalIds(permissionIds)
        if (resolvedPermissionIds.isEmpty()) {
            return
        }

        rolePermissionRepository.deleteByRoleIdAndPermissionIds(roleId, resolvedPermissionIds)
        publishPrivilegeChange(
            changeType = "REVOKE_PERMISSION",
            targetType = "ROLE",
            targetId = roleId,
            roleId = roleId,
            permissionCount = resolvedPermissionIds.size
        )

        logger.info("移除角色权限成功: roleId={}, count={}", roleId, permissionIds.size)
    }

    override fun getPermissionsByRole(roleId: Long): List<String> {
        logger.debug("查询角色权限: roleId={}", roleId)

        val permissionIds = rolePermissionRepository.listByRoleId(roleId)
            .mapNotNull { it.permissionId }
            .distinct()

        if (permissionIds.isEmpty()) {
            return emptyList()
        }

        val permissionsById = permissionRepository.findByIds(permissionIds)
            .associateBy { it.id }

        val uuids = permissionIds.mapNotNull { permissionsById[it]?.uuid }
        // 存量死链兜底：修复前的 deleteTenantPermission 不级联清链，挂链可能指向已删权限。
        // 已删权限的实际授权就是"无"，跳过并告警，而不是让整个角色的权限列表失败
        // （否则控制台的角色权限编辑会被一条死链卡死）。
        val danglingIds = permissionIds.filter { permissionsById[it] == null }
        if (danglingIds.isNotEmpty()) {
            logger.warn(
                "角色权限挂链指向不存在的权限，已跳过: roleId={}, danglingPermissionIds={}",
                roleId, danglingIds
            )
        }
        return uuids
    }

    @Transactional
    override fun clearPermissions(roleId: Long) {
        logger.info("清空角色权限: roleId={}", roleId)

        // legacy ERP sidecar bridge：源端托管角色只读（同步管线自身经 BridgeSyncContext 放行）
        sourceManagedGuard?.assertWritable(BridgeEntityType.ROLE, listOf(roleId))

        val removedCount = rolePermissionRepository.countByRoleId(roleId).toInt()
        rolePermissionRepository.deleteByRoleId(roleId)
        publishPrivilegeChange(
            changeType = "REVOKE_PERMISSION",
            targetType = "ROLE",
            targetId = roleId,
            roleId = roleId,
            permissionCount = removedCount
        )
        logger.info("清空角色权限成功: roleId={}", roleId)
    }

    // ========== 辅助方法 ==========

    private fun toResp(entity: RoleEntity): RoleResp = toResp(entity, null, null)

    /** [parentUuids]/[dataPerms] 为批量预取缓存（list 路径）；null 时单查（单实体路径） */
    private fun toResp(
        entity: RoleEntity,
        parentUuids: Map<Long, String?>?,
        dataPerms: Map<Long, RoleDataPermissionEntity>?
    ): RoleResp {
        val userCount = entity.id?.let(subjectRoleRepository::countByRoleId) ?: 0
        // 只统计指向未删除权限的挂链：存量死链（权限删除未级联清链的历史数据）不计入可见权限数
        val permissionCount = rolePermissionRepository.countLiveByRoleId(entity.id ?: 0L).toInt()
        val parentRoleUuid = parentUuids?.get(entity.parentRoleId)
            ?: entity.parentRoleId?.let { parentId ->
                roleRepository.findByIdForBinding(parentId)?.uuid
            }
        // 批量路径：map 中缺席 = 无配置（不再回源单查，避免 N+1）
        val dataPerm = when {
            dataPerms != null -> dataPerms[entity.id]
            entity.id != null -> roleDataPermissionRepository.findGenericByRoleId(entity.id!!)
            else -> null
        }

        return RoleResp(
            id = entity.uuid ?: throw IllegalStateException("角色UUID为空: ${entity.id ?: "unknown"}"),
            internalId = entity.id,
            tenantId = entity.tenantId?.let { tenantQueryService.getById(it)?.id },
            internalTenantId = entity.tenantId,
            name = entity.name,
            code = entity.code,
            type = if (entity.isBuiltin) RoleTypeEnum.BUILTIN.name else RoleTypeEnum.CUSTOM.name,
            level = entity.level,
            parentRoleUuid = parentRoleUuid,
            maxMembers = entity.maxMembers,
            allPermissionsScope = entity.allPermissionsScope,
            status = entity.status,
            sort = 0,
            dataScope = dataPerm?.toScopeEnum(),
            dataScopeOrgIds = dataPerm?.let { roleDataPermissionRepository.decodeOrgUuids(it) }?.takeIf { it.isNotEmpty() },
            isDefault = false,
            isBuiltin = entity.isBuiltin,
            description = entity.description,
            remark = null,
            createdAt = entity.createdAt,
            userCount = userCount,
            permissionCount = permissionCount
        )
    }

    /**
     * 数据范围落库（通用档整体替换）。CUSTOM 空列表按"不落行"处理——读取侧对无配置角色
     * 回归缺省语义，避免出现"配置了 custom 但无组织"的悬挂态。
     */
    private fun persistDataScope(
        roleId: Long,
        tenantId: Long?,
        scope: DataScopeEnum,
        orgUuids: List<String>?
    ) {
        if (scope == DataScopeEnum.CUSTOM && orgUuids.isNullOrEmpty()) {
            throwError(
                errorCode = ErrorCodeEnum.VALIDATION_ERROR,
                message = "自定义数据范围必须选择至少一个组织"
            )
        }
        roleDataPermissionRepository.replaceGenericScope(
            roleId = roleId,
            tenantId = tenantId,
            scope = scope,
            orgUuids = orgUuids ?: emptyList(),
            operatorId = RequestContext.getUserId()
        )
    }

    /**
     * 批量解析成员标识（§9.6）：uuid 优先（findMembershipByUuid），兼容存量数字串。
     * 任一标识无法解析即整体抛 INVALID_PARAMETER（与既有 fail-fast 语义一致）。
     */
    private fun resolveMembershipIdsOrThrow(ids: List<String>): List<Long> {
        if (ids.isEmpty()) {
            return emptyList()
        }
        val resolved = mutableListOf<Long>()
        val invalid = mutableListOf<String>()
        for (raw in ids) {
            raw.toLongOrNull()?.let { resolved.add(it); continue }
            val byUuid = membershipRepository.findMembershipByUuid(raw)?.id
            if (byUuid != null) {
                resolved.add(byUuid)
            } else {
                invalid.add(raw)
            }
        }
        throwError(
            should = invalid.isNotEmpty(),
            errorCode = ErrorCodeEnum.VALIDATION_ERROR,
            message = "无效的用户ID: %s",
            invalid.joinToString(","),
        )
        return resolved.distinct()
    }

    /** 基数上限校验：null=不限；提供时必须 ≥ 1。 */
    private fun validateMaxMembersOrThrow(maxMembers: Int?): Int? {
        throwError(
            should = maxMembers != null && maxMembers < 1,
            errorCode = ErrorCodeEnum.VALIDATION_ERROR,
            message = "角色基数上限必须为正整数（null=不限）: $maxMembers",
        )
        return maxMembers
    }

    /**
     * 解析并校验父角色（RBAC1 继承链），返回父角色内部ID（null=根角色）。
     *
     * 校验：存在、租户可见（本租户或 tenant_id=0 全局）、非自身、无环
     * （沿候选父逐级上溯，visited 集合保证即使存量数据已环也能终止）。
     */
    private fun resolveParentRoleIdOrThrow(parentRoleUuid: String?, selfId: Long? = null): Long? {
        if (parentRoleUuid.isNullOrBlank()) {
            return null
        }
        val parent = roleRepository.findByUuid(parentRoleUuid)
            ?: throwError(ErrorCodeEnum.ROLE_PARENT_INVALID, "父角色不存在: $parentRoleUuid")
        val currentTenantId = RequestContext.getTenantId()
        throwError(
            should = parent.tenantId != 0L && parent.tenantId != currentTenantId,
            errorCode = ErrorCodeEnum.ROLE_PARENT_INVALID,
            message = "父角色不属于当前租户，不能引用: ${parent.code}",
        )
        val parentId = parent.id ?: throwError(ErrorCodeEnum.ROLE_PARENT_INVALID, "父角色缺少内部ID: $parentRoleUuid")
        throwError(
            should = selfId != null && parentId == selfId,
            errorCode = ErrorCodeEnum.ROLE_PARENT_CYCLE,
            message = "父角色不能是角色自身: ${parent.code}",
        )
        if (selfId != null) {
            var cursorId: Long? = parentId
            val visited = mutableSetOf<Long>()
            while (cursorId != null && visited.add(cursorId)) {
                throwError(
                    should = cursorId == selfId,
                    errorCode = ErrorCodeEnum.ROLE_PARENT_CYCLE,
                    message = "父链将形成环（${parent.code} 的祖先链包含自身），不能设置该父角色",
                )
                cursorId = roleRepository.findByIdForBinding(cursorId)?.parentRoleId
            }
        }
        return parentId
    }

    private fun resolveRoleEntity(identifier: String): RoleEntity? {
        if (identifier.isBlank()) {
            return null
        }

        val byUuid = roleRepository.findByUuid(identifier)
        if (byUuid != null) {
            return byUuid
        }

        val internalId = identifier.toLongOrNull() ?: return null
        val byId = roleRepository.findById(internalId)
        return byId?.takeIf { it.deletedAt == null }
    }

    private fun resolveRoleInternalId(identifier: String): Long? {
        return resolveRoleEntity(identifier)?.id
    }

    private fun resolveSubjectTenantId(userId: Long): Long {
        return resolveSubjectTenantIds(listOf(userId))[userId]
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "用户成员关系不存在: $userId")
    }

    /** 批量取成员（事件侧顺带回填 targetUsername）；键为 membership.id */
    private fun loadMemberships(userIds: Collection<Long>): Map<Long, MembershipEntity> {
        val normalizedUserIds = userIds.distinct()
        if (normalizedUserIds.isEmpty()) {
            return emptyMap()
        }

        return membershipRepository.findMembershipsByIds(normalizedUserIds)
            .filter { it.deletedAt == null }
            .mapNotNull { membership ->
                val subjectId = membership.id ?: return@mapNotNull null
                subjectId to membership
            }
            .toMap()
    }

    private fun resolveSubjectTenantIds(userIds: Collection<Long>): Map<Long, Long> =
        loadMemberships(userIds).mapNotNull { (subjectId, membership) ->
            membership.tenantId?.let { subjectId to it }
        }.toMap()

    private fun resolvePermissionInternalIds(permissionIdentifiers: List<String>): List<Long> {
        val normalized = permissionIdentifiers.mapNotNull { identifier ->
            identifier.trim().takeIf { it.isNotBlank() }
        }
        if (normalized.isEmpty()) {
            return emptyList()
        }

        val permissionsByUuid = permissionRepository.findByUuids(normalized).associateNotNull { permission ->
            val uuid = permission.uuid ?: return@associateNotNull null
            val id = permission.id ?: return@associateNotNull null
            uuid to id
        }

        return normalized.mapNotNull { identifier ->
            permissionsByUuid[identifier] ?: identifier.toLongOrNull()
        }.distinct()
    }

    override fun getRoleUsersByFilter(
        roleId: Long,
        filter: String?,
        q: String?,
        sort: String?,
        pageNum: Long,
        pageSize: Long
    ): PageResult<net.uiam.core.domain.resp.UserResp> {
        logger.info("查询角色用户列表(rsql): roleId={}, page={}, size={}", roleId, pageNum, pageSize)

        // filter/q 编译为 DB 侧谓词；membership 软删/租户哨兵 + EXISTS(角色关联) 基线由仓储层强制追加
        val extra = listOfNotNull(
            MembershipRsqlFilterAdapter.parse(filter),
            MembershipRsqlFilterAdapter.keyword(q)
        ).reduceOrNull { acc, next -> acc.and(next) }

        val tenantUuidCache = mutableMapOf<Long, String?>()
        return membershipRepository.pageMembershipsByRoleFilter(
            roleId = roleId,
            extraCondition = extra,
            orderBy = MembershipRsqlFilterAdapter.sort(sort),
            pageNum = pageNum,
            pageSize = pageSize
        ).map { membership -> toUserResp(membership, tenantUuidCache) }
    }

    private fun toUserResp(
        membership: MembershipEntity,
        tenantUuidCache: MutableMap<Long, String?>
    ): net.uiam.core.domain.resp.UserResp {
        return try {
            val tenantInternalId = membership.tenantId
            val tenantUuid = tenantInternalId?.let { id ->
                tenantUuidCache.getOrPut(id) { tenantQueryService.getById(id)?.id }
            }
            net.uiam.core.domain.resp.UserResp(
                id = membership.uuid,
                internalId = membership.id,
                tenantId = tenantUuid,
                internalTenantId = tenantInternalId,
                username = membership.username,
                nickname = membership.displayName,
                realName = null,
                mobile = membership.phone,
                email = membership.email,
                avatar = membership.avatarUrl,
                gender = null,
                status = membership.status,
                locked = null,
                lastLoginTime = null,
                lastLoginIp = null,
                createdAt = membership.createdAt?.toLocalDateTime()
            )
        } catch (e: Exception) {
            logger.error("转换 membership 到 UserResp 失败", e)
            throw e
        }
    }

    private inline fun <T, K, V> Iterable<T>.associateNotNull(transform: (T) -> Pair<K, V>?): Map<K, V> {
        val destination = LinkedHashMap<K, V>()
        for (element in this) {
            val pair = transform(element) ?: continue
            destination[pair.first] = pair.second
        }
        return destination
    }
}
