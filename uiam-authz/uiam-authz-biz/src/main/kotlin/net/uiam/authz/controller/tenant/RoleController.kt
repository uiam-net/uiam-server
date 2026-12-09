package net.uiam.authz.controller.tenant

import tech.zhenbei.unilibs.rest.pagination.toPageAll
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.authz.domain.enums.SpecialRoleEnum
import net.uiam.authz.domain.query.CreateRoleQuery
import net.uiam.authz.domain.query.GetRoleStatsQuery
import net.uiam.authz.domain.resp.RoleResp
import net.uiam.authz.domain.resp.RoleStatistics
import net.uiam.authz.domain.resp.RoleSummarySuggestionResp
import net.uiam.authz.service.impl.RoleChangeImpactService
import net.uiam.authz.service.impl.RoleSummaryGenerationService
import net.uiam.authz.domain.req.RoleChangeImpactReq
import net.uiam.authz.domain.resp.RoleChangeImpactResp
import net.uiam.authz.service.IRoleService
import net.uiam.authz.domain.req.CreateRoleReq as AuthzCreateRoleReq
import net.uiam.authz.domain.req.UpdateRoleReq as AuthzUpdateRoleReq
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.service.identity.IMembershipBaseService
import net.uiam.authz.domain.req.AssignPermissionsReq
import net.uiam.authz.domain.req.AssignUserRolesReq
import net.uiam.authz.domain.req.AddUsersToRoleReq
import net.uiam.authz.domain.req.RoleCreateReq
import net.uiam.authz.domain.req.UpdateRoleReqSimple
import net.uiam.core.util.SecurityUtils
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.jooq.extension.PageRequests
import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.Parameter
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.http.HttpStatus
import org.springframework.web.bind.annotation.*
import jakarta.validation.Valid

/**
 * 管理端 - 角色管理 Controller
 *
 * 提供管理所有的角色 API：
 * - 角色 CRUD 操作
 * - 用户角色分配
 * - 角色统计
 *
 * 路径前缀：/admv1/roles
 *
 * @author UIAM Team
 * @since 2026-02-06
 */
@Tag(name = "🔑 角色权限管理", description = "角色 CRUD、用户角色分配、角色统计")
@RestController("sysRoleController")
@RequestMapping("/admv1/roles")
class RoleController(
    private val roleService: IRoleService,
    private val membershipService: IMembershipBaseService,
    private val roleSummaryGenerationService: RoleSummaryGenerationService,
    private val roleChangeImpactService: RoleChangeImpactService,
    private val tenantRepository: net.uiam.core.repository.TenantRepository,
) {

    private fun isSystemAdmin(): Boolean = SecurityUtils.hasRole(SpecialRoleEnum.SYSTEM_ADMIN.code)

    private fun validateTenantAccess(roleTenantId: Long?) {
        val currentTenantId = RequestContext.getTenantId()
            ?: throwError(ErrorCodeEnum.TENANT_CONTEXT_REQUIRED, "无法获取当前租户ID")
        if (roleTenantId == null || roleTenantId != currentTenantId) {
            // 跨租户守卫（R18）：对外与「查不到」同码（404，防枚举），detail 用不泄露的中性文案，
            // 原始租户信息只进日志
            logger.warn(
                "跨租户角色访问被拒绝: roleTenantId={}, currentTenantId={}",
                roleTenantId, currentTenantId
            )
            throwError(ErrorCodeEnum.ROLE_NOT_FOUND, "角色不存在")
        }
    }

    private fun requireSpaceContext() {
        if (!RequestContext.hasSpace()) {
            throwError(ErrorCodeEnum.INVALID_PARAMETER, "空间上下文未设置，请提供 X-Space-Id Header")
        }
    }

    /** 不存在与跨租户（validateTenantAccess）同码同形：404 role_not_found + 中性文案，不泄露他租户角色的存在性 */
    private fun requireRole(id: String): RoleResp {
        return roleService.getByUuid(id)
            ?: throwError(ErrorCodeEnum.ROLE_NOT_FOUND, "角色不存在")
    }

    private fun requireRoleInternalId(id: String): Long {
        return requireRole(id).internalId
            ?: throw IllegalStateException("角色内部ID缺失: $id")
    }

    private val logger = org.slf4j.LoggerFactory.getLogger(RoleController::class.java)

    // Note: Role checks might need a validateTenantAccess function, but authz context usually
    // relies on the tenant ID present in the role record itself.
    private fun resolveTenantCode(requestedTenantCode: String?): String {
        if (isSystemAdmin() && !requestedTenantCode.isNullOrBlank()) {
            return requestedTenantCode // 系统管理员可指定任意租户
        }
        return RequestContext.getTenantId()?.toString() ?: throwError(ErrorCodeEnum.TENANT_CONTEXT_REQUIRED, "无法获取当前租户ID")
    }

    private fun resolveSpaceId(): Long {
        return RequestContext.requireSpaceId()
    }

    // ========== 角色 CRUD ==========

    /**
     * 查询角色详情
     *
     * GET /admv1/roles/{id}
     */
    @GetMapping("/{id}")
    @Operation(summary = "查询角色详情", description = "根据角色ID查询详细信息")
    fun getRole(
        @Parameter(description = "角色ID") @PathVariable("id") id: String
    ): RoleResp {
        val role = requireRole(id)
        if (!isSystemAdmin()) {
            validateTenantAccess(role.internalTenantId)
        }
        return role
    }

    /**
     * 分页查询角色列表
     *
     * GET /admv1/roles
     *
     * 标准参数：q(关键词)/filter(RSQL)/sort/page/size；page_num/page_size/keyword
     * 为兼容旧参数，与标准参数合并而非互斥。
     */
    @GetMapping
    @Operation(
        summary = "分页查询角色",
        description = "分页查询角色列表。标准参数：q(关键词)/filter(RSQL)/sort/page/size；" +
            "page_num/page_size/keyword 为兼容旧参数，与标准参数合并而非互斥"
    )
    fun pageRoles(
        @RequestParam(required = false) q: String?,
        @RequestParam(required = false) filter: String?,
        @RequestParam(required = false) sort: String?,
        @RequestParam(required = false) page: Long?,
        @RequestParam(required = false) size: Long?,
        @Parameter(description = "当前页") @RequestParam(name = "page_num", required = false) pageNumLegacy: Long?,
        @Parameter(description = "每页大小") @RequestParam(name = "page_size", required = false) pageSizeLegacy: Long?,
        @Parameter(description = "搜索关键词") @RequestParam(required = false) keyword: String?
    ): PageResult<RoleResp> {
        requireSpaceContext()
        val tenantId = resolveTenantCode(null).toLongOrNull()
            ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无法获取当前租户ID")
        val spaceId = resolveSpaceId()
        logger.info(
            "分页查询角色: tenantId={}, spaceId={}, page={}, size={}, q={}, keyword={}",
            tenantId, spaceId, page ?: pageNumLegacy, size ?: pageSizeLegacy, q, keyword
        )
        return roleService.pageByFilter(
            tenantId = tenantId,
            spaceId = spaceId,
            filter = filter,
            q = q ?: keyword,
            sort = sort,
            pageNum = PageRequests.clampPage(page ?: pageNumLegacy),
            pageSize = PageRequests.clampSize(size ?: pageSizeLegacy)
        )
    }

    /**
     * 创建角色
     *
     * POST /system/roles?tenantId=xxx
     */
    @ResponseStatus(HttpStatus.CREATED)
    @PostMapping
    @Operation(summary = "创建角色", description = "在指定租户下创建新角色")
    @RequiresPermission(value = ["tenant:role:create"])
    fun createRole(
        query: CreateRoleQuery,
        @Valid @RequestBody request: RoleCreateReq
    ): RoleResp {
        requireSpaceContext()
        // §9.6 入参 uuid 化：系统管理员经 tenant uuid 指定归属租户，仓储解析内部 id
        val requestedTenantUuid = query.tenantUuid
        val tenantId = if (isSystemAdmin() && !requestedTenantUuid.isNullOrBlank()) {
            tenantRepository.findTenantByUuid(requestedTenantUuid)?.id
                ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "目标租户不存在: $requestedTenantUuid")
        } else {
            RequestContext.getTenantId() ?: throwError(ErrorCodeEnum.TENANT_CONTEXT_REQUIRED, "无法获取当前租户ID")
        }

        logger.info("创建角色: tenantId={}, spaceId={}, name={}", tenantId, RequestContext.getSpaceId(), request.name)

        // 转换 core 模块的 RoleCreateReq 到 authz 模块的 RoleCreateReq
        val authzRequest = AuthzCreateRoleReq(
            tenantId = tenantId,
            name = request.name,
            code = request.code,
            type = "CUSTOM",
            dataScope = request.dataScope ?: net.uiam.authz.domain.enums.DataScopeEnum.ALL,
            dataScopeOrgIds = request.dataScopeOrgIds,
            isDefault = false,
            description = request.description,
            parentRoleUuid = request.parentRoleUuid,
            maxMembers = request.maxMembers,
            sort = 0,
            remark = null
        )
        return roleService.create(authzRequest)
    }

    /**
     * 更新角色
     *
     * PUT /system/roles/{id}
     */
    @PutMapping("/{id}")
    @Operation(summary = "更新角色", description = "更新角色信息")
    @RequiresPermission(value = ["tenant:role:update"])
    fun updateRole(
        @Parameter(description = "角色ID") @PathVariable("id") id: String,
        @Valid @RequestBody request: UpdateRoleReqSimple
    ): RoleResp {
        val existingRole = requireRole(id)

        if (!isSystemAdmin()) {
            validateTenantAccess(existingRole.internalTenantId)
        }

        // 转换 core 模块的 UpdateRoleReq 到 authz 模块的 UpdateRoleReq。
        // 父级/基数/数据范围为三态语义（见 UpdateRoleReqSimple 字段注释）：
        // 缺省 → 沿用 existing（dataScope 传 null 即"不变"）；
        // data_scope 提供时整体替换，data_scope_org_ids 随之生效。
        val authzRequest = AuthzUpdateRoleReq(
            id = existingRole.internalId ?: throw IllegalStateException("角色内部ID缺失: $id"),
            name = request.name ?: existingRole.name,
            code = existingRole.code,
            dataScope = request.dataScope,
            dataScopeOrgIds = request.dataScopeOrgIds,
            isDefault = existingRole.isDefault,
            description = (request.description ?: existingRole.description) ?: "",
            parentRoleUuid = when {
                request.parentRoleUuid == null -> existingRole.parentRoleUuid
                request.parentRoleUuid!!.isEmpty() -> null
                else -> request.parentRoleUuid
            },
            maxMembers = when {
                request.maxMembers == null -> existingRole.maxMembers
                request.maxMembers!! < 0 -> null
                else -> request.maxMembers
            },
            sort = existingRole.sort,
            remark = existingRole.remark
        )
        return roleService.update(authzRequest)
    }

    /**
     * 删除角色
     *
     * DELETE /system/roles/{id}
     */
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @DeleteMapping("/{id}")
    @Operation(summary = "删除角色", description = "软删除指定角色")
    @RequiresPermission(value = ["tenant:role:delete"])
    fun deleteRole(
        @Parameter(description = "角色ID") @PathVariable("id") id: String
    ) {
        val existingRole = requireRole(id)
        if (!isSystemAdmin()) {
            validateTenantAccess(existingRole.internalTenantId)
        }
        val deleted = roleService.delete(existingRole.internalId ?: throw IllegalStateException("角色内部ID缺失: $id"))
        if (!deleted) {
            throw NoSuchElementException("角色不存在或删除失败: $id")
        }
    }

    // ========== 用户角色分配 ==========

    /**
     * 获取用户的所有角色
     *
     * GET /system/roles/user/{userId}
     */
    @GetMapping("/user/{userId}")
    @Operation(summary = "获取用户角色", description = "获取指定用户的所有角色")
    fun getUserRoles(
        @Parameter(description = "用户ID") @PathVariable userId: String
    ): PageResult<RoleResp> {
        return (roleService.getRolesByUser(resolveMembershipInternalIdOrThrow(userId))).toPageAll()
    }

    /**
     * 为用户分配角色
     *
     * POST /system/roles/user/{userId}/assign
     */
    @PostMapping("/user/{userId}/assign")
    @Operation(summary = "为用户分配角色", description = "批量为用户分配角色；userId 为 membership uuid")
    @RequiresPermission(value = ["tenant:role:assign"])
    fun assignRolesToUser(
        @Parameter(description = "成员UUID") @PathVariable userId: String,
        @Valid @RequestBody request: AssignUserRolesReq
    ): Int {
        val createdBy = resolveCreatedBy()
        val membershipInternalId = membershipService.getByUuid(userId)?.internalId
            ?: throw NoSuchElementException("成员不存在: $userId")
        roleService.replaceUserRoles(membershipInternalId, request.roleIds, createdBy, null)
        return request.roleIds.size
    }

    /**
     * 用户路径参数解析（§9.6 入参 uuid 化）：uuid 优先（membership uuid），
     * 兼容存量数字串；两者皆无法解析 → VALIDATION_ERROR（400，非裸 500）。
     */
    private fun resolveMembershipInternalIdOrThrow(userId: String): Long {
        // 存量数字串直通（内部 id）；uuid 形态走 membership uuid 解析；
        // 非法形态（打到 PG uuid 列会 500）与查无 → VALIDATION_ERROR
        userId.toLongOrNull()?.let { return it }
        val uuidShape = userId.length == 36 && userId.count { it == '-' } == 4
        if (!uuidShape) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "无效的用户ID: $userId")
        }
        return membershipService.getByUuid(userId)?.internalId
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "成员不存在: $userId")
    }

    /**
     * 操作者身份解析（createdBy）：RequestContext.userId（人类请求）→ JWT `membership_id`
     * claim（机器主体 client_credentials token 无 user_id，按 M2M_TOKEN_CLAIMS_SPEC 携带
     * membership_id）→ 两者皆无才报业务错（VALIDATION_ERROR，而非裸 IllegalStateException 500）。
     */
    private fun resolveCreatedBy(): Long {
        RequestContext.getUserId()?.let { return it }
        return when (val claim = SecurityUtils.getClaim("membership_id")) {
            is Number -> claim.toLong()
            is String -> claim.toLongOrNull()
            else -> null
        } ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "无法确定操作者身份")
    }

    /**
     * 移除用户角色
     *
     * DELETE /system/roles/user/{userId}/role/{roleId}
     */
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @DeleteMapping("/user/{userId}/role/{roleId}")
    @Operation(summary = "移除用户角色", description = "从用户移除指定角色")
    @RequiresPermission(value = ["tenant:role:assign"])
    fun removeRoleFromUser(
        @Parameter(description = "用户ID") @PathVariable userId: String,
        @Parameter(description = "角色ID") @PathVariable roleId: String
    ) {
        roleService.removeFromUser(
            resolveMembershipInternalIdOrThrow(userId),
            requireRoleInternalId(roleId)
        )
    }

    // ========== 统计分析 ==========

    /**
     * 获取角色统计
     *
     * GET /system/roles/stats
     */
    @GetMapping("/stats")
    @Operation(summary = "角色统计", description = "获取角色的统计数据")
    fun getRoleStats(
        query: GetRoleStatsQuery
    ): RoleStatistics {
        requireSpaceContext()
        val tenantId = resolveTenantCode(query.tenantId)
        val spaceId = resolveSpaceId()
        logger.info("获取角色统计: tenantId={}, spaceId={}", tenantId, spaceId)
        return roleService.getStatistics(tenantId.toLongOrNull() ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的租户ID"), spaceId)
    }

    /**
     * 获取角色已分配权限
     *
     * GET /admv1/roles/{id}/permissions
     */
    @GetMapping("/{id}/permissions")
    @Operation(summary = "获取角色权限", description = "查询指定角色当前已分配的权限ID列表")
    fun getRolePermissions(
        @Parameter(description = "角色ID") @PathVariable("id") id: String
    ): PageResult<String> {
        val role = requireRole(id)

        if (!isSystemAdmin()) {
            validateTenantAccess(role.internalTenantId)
        }

        return (roleService.getPermissionsByRole(role.internalId ?: throw IllegalStateException("角色内部ID缺失: $id"))).toPageAll()
    }

    /**
     * 配置角色权限
     *
     * POST /admv1/roles/{id}/permissions
     */
    @PostMapping("/{id}/permissions")
    @Operation(summary = "配置角色权限", description = "覆盖指定角色的权限列表")
    @RequiresPermission(value = ["tenant:role:assign"])
    fun assignRolePermissions(
        @Parameter(description = "角色ID") @PathVariable("id") id: String,
        @Valid @RequestBody request: AssignPermissionsReq
    ) {
        val role = requireRole(id)

        if (!isSystemAdmin()) {
            validateTenantAccess(role.internalTenantId)
        }

        val currentUserId = SecurityUtils.getCurrentUserId()
        val currentUserIdLong = currentUserId?.toLongOrNull()
        roleService.assignPermissions(
            role.internalId ?: throw IllegalStateException("角色内部ID缺失: $id"),
            request.permissionIds,
            currentUserIdLong
        )
    }

    // ========== 角色用户管理 ==========

    /**
     * 获取角色的用户列表
     *
     * GET /admv1/roles/{roleId}/users
     *
     * 改为 membership + EXISTS(authz_subject_roles) DB 侧分页；filter/sort 白名单
     * 复用 MembershipRsqlFilterAdapter；roleId 是路径参数基线，不是 filter selector。
     * current/size/keyword 为兼容旧参数，与标准参数合并而非互斥。
     */
    @GetMapping("/{roleId}/users")
    @Operation(
        summary = "获取角色用户列表",
        description = "分页查询拥有该角色的用户列表。标准参数：q(关键词)/filter(RSQL)/sort/page/size；" +
            "current/size/keyword 为兼容旧参数，与标准参数合并而非互斥"
    )
    fun getRoleUsers(
        @Parameter(description = "角色ID") @PathVariable roleId: String,
        @RequestParam(required = false) q: String?,
        @RequestParam(required = false) filter: String?,
        @RequestParam(required = false) sort: String?,
        @RequestParam(required = false) page: Long?,
        @RequestParam(defaultValue = "20") size: Long,
        @Parameter(description = "当前页") @RequestParam(required = false) current: Long?,
        @Parameter(description = "搜索关键词") @RequestParam(required = false) keyword: String?
    ): PageResult<net.uiam.core.domain.resp.UserResp> {
        val role = requireRole(roleId)
        if (!isSystemAdmin()) {
            validateTenantAccess(role.internalTenantId)
        }
        return roleService.getRoleUsersByFilter(
            roleId = role.internalId ?: throw IllegalStateException("角色内部ID缺失: $roleId"),
            filter = filter,
            q = q ?: keyword,
            sort = sort,
            pageNum = PageRequests.clampPage(page ?: current),
            pageSize = PageRequests.clampSize(size)
        )
    }

    /**
     * 为角色添加用户
     *
     * POST /admv1/roles/{roleId}/users
     */
    @PostMapping("/{roleId}/users")
    @Operation(summary = "为角色添加用户", description = "批量为用户分配该角色")
    @RequiresPermission(value = ["tenant:role:assign"])
    fun addUsersToRole(
        @Parameter(description = "角色ID") @PathVariable roleId: String,
        @RequestBody request: AddUsersToRoleReq
    ): Int {
        val role = requireRole(roleId)
        if (!isSystemAdmin()) {
            validateTenantAccess(role.internalTenantId)
        }
        return roleService.addUsersToRole(
            role.internalId ?: throw IllegalStateException("角色内部ID缺失: $roleId"),
            request.userIds
        )
    }

    /**
     * 从角色移除用户
     *
     * DELETE /admv1/roles/{roleId}/users/{userId}
     */
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @DeleteMapping("/{roleId}/users/{userId}")
    @Operation(summary = "从角色移除用户", description = "从指定用户移除该角色")
    @RequiresPermission(value = ["tenant:role:assign"])
    fun removeUserFromRole(
        @Parameter(description = "角色ID") @PathVariable roleId: String,
        @Parameter(description = "用户ID") @PathVariable userId: String
    ) {
        val role = requireRole(roleId)
        if (!isSystemAdmin()) {
            validateTenantAccess(role.internalTenantId)
        }
        val removed = roleService.removeFromUser(
            resolveMembershipInternalIdOrThrow(userId),
            role.internalId ?: throw IllegalStateException("角色内部ID缺失: $roleId")
        )
        throwError(
            should = !removed,
            errorCode = ErrorCodeEnum.VALIDATION_ERROR,
            message = "移除失败，用户可能不拥有该角色",
        )
    }

    /**
     * AI 生成角色摘要建议（只读，不落库）
     *
     * 确认后走既有 PUT /admv1/roles/{id} 回写 description。
     */
    @PostMapping("/{id}/summarize")
    @Operation(
        summary = "AI 生成角色摘要",
        description = "根据角色的权限清单生成一句中文职责描述建议；只读不落库，" +
            "确认后调用更新接口回写 description。未配置 uiam.ai.llm 时报 AI_NOT_CONFIGURED"
    )
    @RequiresPermission(value = ["tenant:role:view"])
    fun summarizeRole(
        @Parameter(description = "角色ID") @PathVariable("id") id: String
    ): RoleSummarySuggestionResp {
        val role = requireRole(id)
        if (!isSystemAdmin()) {
            validateTenantAccess(role.internalTenantId)
        }
        logger.info("AI 生成角色摘要: roleId={}", id)
        return roleSummaryGenerationService.summarize(id)
    }

    /**
     * AI 角色权限变更影响说明（只读，不落库）
     *
     * 以传入候选权限集与当前集做 diff，生成新增/移除影响说明与风险提示；
     * 保存仍走既有权限分配接口。
     */
    @PostMapping("/{id}/change-impact")
    @Operation(
        summary = "AI 角色变更影响说明",
        description = "以候选完整权限集 diff 当前集，生成影响说明与风险提示；只读不落库。" +
            "未配置 uiam.ai.llm 时报 AI_NOT_CONFIGURED"
    )
    @RequiresPermission(value = ["tenant:role:view"])
    fun changeImpact(
        @Parameter(description = "角色ID") @PathVariable("id") id: String,
        @RequestBody req: RoleChangeImpactReq
    ): RoleChangeImpactResp = roleChangeImpactService.explain(id, req)
}
