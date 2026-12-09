package net.uiam.dept.controller

import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.rest.pagination.toPageAll
import net.uiam.core.annotation.RequiresFeature
import net.uiam.authz.annotation.RequiresDataPermission
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.core.context.RequestContext
import net.uiam.core.controller.BaseController
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.enums.Feature
import net.uiam.core.domain.resp.MembershipResp
import net.uiam.core.exception.throwError
import net.uiam.core.service.authz.IRoleCheckService
import net.uiam.core.service.identity.IMembershipBaseService
import net.uiam.core.service.system.ITenantBaseService
import net.uiam.dept.domain.query.*
import net.uiam.dept.domain.req.CreateOrgReq
import net.uiam.dept.domain.req.MergeReq
import net.uiam.dept.domain.req.MoveReq
import net.uiam.dept.domain.req.UpdateOrgReq
import net.uiam.dept.domain.resp.OrganizationQuotaUsage
import net.uiam.dept.domain.resp.OrganizationResp
import net.uiam.dept.domain.resp.OrganizationStatistics
import net.uiam.dept.domain.resp.OrganizationTreeNode
import net.uiam.dept.service.IOrganizationService
import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.Parameter
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.http.HttpStatus
import org.springframework.web.bind.annotation.*
import jakarta.validation.Valid
import org.slf4j.LoggerFactory

/**
 * 组织架构管理控制器
 *
 * 提供组织架构的完整生命周期管理 API：
 * - CRUD 操作
 * - 树形结构管理
 * - 成员管理
 * - 配额管理
 * - 统计查询
 *
 * 路径前缀：/admv1/organizations
 *
 * @author UIAM Team
 * @since 1.0.0
 */
@RequiresFeature([Feature.ORGANIZATION])
@Tag(name = "🏢 组织架构管理", description = "组织架构 CRUD、树形管理、成员管理、配额管理")
@RestController("deptOrganizationController")
@RequestMapping("/admv1/organizations")
class OrganizationController(
    private val organizationService: IOrganizationService,
    private val roleCheckService: IRoleCheckService,
    private val tenantBaseService: ITenantBaseService,
    private val membershipBaseService: IMembershipBaseService
) : BaseController() {

    private val logger = LoggerFactory.getLogger(OrganizationController::class.java)

    private fun isSystemAdmin(): Boolean {
        return roleCheckService.isSystemAdmin()
    }

    private fun organizationNotFound(): Nothing =
        throwError(ErrorCodeEnum.ORGANIZATION_NOT_FOUND, "组织不存在")

    /**
     * 跨租户守卫：按**内部**租户 id 比对。Resp 对外的 `tenantId` 是 uuid（uuid-only 契约），
     * 与上下文里的数字租户 id 永远不等——此前直接拿它比对，租户管理员访问本租户的组织
     * 一律 403 `tenant_mismatch`。与「查不到」同码同形（404 + 中性文案，防枚举），细节只进日志。
     */
    private fun requireSameTenant(org: OrganizationResp) {
        if (isSystemAdmin()) return
        val currentTenantId = RequestContext.getTenantId()
        if (org.internalTenantId == null || org.internalTenantId != currentTenantId) {
            logger.warn(
                "跨租户组织访问被拒绝: organizationId={}, orgTenantId={}, currentTenantId={}",
                org.id, org.internalTenantId, currentTenantId
            )
            organizationNotFound()
        }
    }

    private fun resolveTenantId(requestedTenantId: String?): String {
        return if (isSystemAdmin()) {
            requestedTenantId ?: requireCurrentTenantId()
        } else {
            requireCurrentTenantId()
        }
    }

    private fun resolveTenantInternalId(identifier: String): Long {
        tenantBaseService.getByUuid(identifier)?.internalId?.let { return it }
        return identifier.toLongOrNull()
            ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的租户ID: $identifier")
    }

    private fun resolveOrganization(identifier: String): OrganizationResp? {
        organizationService.getByUuid(identifier)?.let { return it }
        return identifier.toLongOrNull()?.let(organizationService::getById)
    }

    /** 查不到 → 404 organization_not_found（中性文案，不回显标识；跨租户守卫走同一个出口） */
    private fun requireOrganization(identifier: String): OrganizationResp {
        return resolveOrganization(identifier) ?: organizationNotFound()
    }

    /**
     * 成员路径参数解析（§九.6 入参 uuid 化，先例 RoleController.resolveMembershipInternalIdOrThrow）：
     * uuid（membership uuid）优先，兼容存量数字串；两者皆无法解析 → 业务错误（400/404，非裸 500）。
     */
    private fun resolveMembershipInternalIdOrThrow(membershipId: String): Long {
        // 存量数字串直通（内部 id）；uuid 形态走 membership uuid 解析；
        // 非法形态先格式拒绝（VALIDATION_ERROR，避免打到 uuid 查询后仍含混）
        membershipId.toLongOrNull()?.let { return it }
        val uuidShape = membershipId.length == 36 && membershipId.count { it == '-' } == 4
        if (!uuidShape) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "无效的成员ID: $membershipId")
        }
        return membershipBaseService.getByUuid(membershipId)?.internalId
            ?: throwError(ErrorCodeEnum.MEMBERSHIP_NOT_FOUND, "成员不存在: $membershipId")
    }

    // ========== CRUD 基础操作 ==========

    /**
     * 创建组织
     */
    @ResponseStatus(HttpStatus.CREATED)
    @PostMapping
    @RequiresPermission(value = ["tenant:organization:create"])
    @Operation(summary = "创建组织", description = "创建新的组织节点")
    fun create(@Valid @RequestBody req: CreateOrgReq): OrganizationResp {
        return organizationService.create(req) // FIXME: ensure service level tenant injection is robust
    }

    /**
     * 更新组织
     */
    @PutMapping("/{id}")
    @RequiresPermission(value = ["tenant:organization:update"])
    @Operation(summary = "更新组织", description = "更新组织信息")
    fun update(
        @Parameter(description = "组织ID") @PathVariable("id") id: String,
        @Valid @RequestBody req: UpdateOrgReq
    ): OrganizationResp {
        val org = requireOrganization(id)
        val internalId = org.internalId ?: throw IllegalStateException("组织内部ID为空: $id")

        requireSameTenant(org)
        return organizationService.update(internalId, req)
    }

    /**
     * 删除组织（软删除）
     */
    @DeleteMapping("/{id}")
    @RequiresPermission(value = ["tenant:organization:delete"])
    @Operation(summary = "删除组织", description = "软删除指定组织")
    fun delete(@Parameter(description = "组织ID") @PathVariable("id") id: String): Boolean {
        val org = requireOrganization(id)
        val internalId = org.internalId ?: throw IllegalStateException("组织内部ID为空: $id")

        requireSameTenant(org)
        return organizationService.delete(internalId)
    }

    /**
     * 根据ID查询组织
     */
    @GetMapping("/{id}")
    @Operation(summary = "查询组织详情", description = "根据ID查询组织详细信息")
    fun getById(@Parameter(description = "组织ID") @PathVariable("id") id: String): OrganizationResp {
        val org = requireOrganization(id)

        requireSameTenant(org)
        return org
    }

    /**
     * 根据代码查询组织
     */
    @GetMapping("/by-code")
    @Operation(summary = "根据代码查询组织", description = "根据租户和代码查询组织")
    @Deprecated("读碎片（组织主面为 tree，暂无列表 filter 替代）；保留至组织列表 filter 就绪，新集成勿用")
    fun getByCode(
        query: GetByCodeQuery
    ): OrganizationResp {
        val targetTenantId = resolveTenantInternalId(resolveTenantId(query.tenantId))
        return organizationService.getByCode(targetTenantId, query.code) ?: organizationNotFound()
    }

    // ========== 树形操作 ==========

    /**
     * 获取组织树
     */
    @GetMapping("/tree")
    @Operation(summary = "获取组织树", description = "获取完整的组织架构树")
    fun getTree(
        query: GetTreeQuery
    ): PageResult<OrganizationTreeNode> {
        val targetTenantId = resolveTenantInternalId(resolveTenantId(query.tenantId))
        return (organizationService.getTree(targetTenantId)).toPageAll()
    }

    /**
     * 获取直接子节点
     */
    @GetMapping("/{parentId}/children")
    @Operation(summary = "获取子组织", description = "获取组织的直接子节点")
    fun getChildren(
        @Parameter(description = "父组织ID") @PathVariable("parentId") parentId: String
    ): PageResult<OrganizationResp> {
        val org = requireOrganization(parentId)
        val internalId = org.internalId ?: throw IllegalStateException("组织内部ID为空: $parentId")

        requireSameTenant(org)
        return (organizationService.getChildren(internalId)).toPageAll()
    }

    /**
     * 获取所有子孙节点
     */
    @GetMapping("/{orgId}/descendants")
    @Operation(summary = "获取所有子孙节点", description = "获取组织的所有后代节点")
    fun getDescendants(
        @Parameter(description = "组织ID") @PathVariable("orgId") orgId: String
    ): PageResult<OrganizationResp> {
        val org = requireOrganization(orgId)
        val internalId = org.internalId ?: throw IllegalStateException("组织内部ID为空: $orgId")

        requireSameTenant(org)
        return (organizationService.getDescendants(internalId)).toPageAll()
    }

    /**
     * 获取所有祖先节点
     */
    @GetMapping("/{orgId}/ancestors")
    @Operation(summary = "获取所有祖先节点", description = "获取组织的所有祖先节点")
    fun getAncestors(
        @Parameter(description = "组织ID") @PathVariable("orgId") orgId: String
    ): PageResult<OrganizationResp> {
        val org = requireOrganization(orgId)
        val internalId = org.internalId ?: throw IllegalStateException("组织内部ID为空: $orgId")

        requireSameTenant(org)
        return (organizationService.getAncestors(internalId)).toPageAll()
    }

    /**
     * 移动节点到新的父节点
     */
    @PostMapping("/{childId}/move")
    @RequiresPermission(value = ["tenant:organization:update"])
    @Operation(summary = "移动组织", description = "将组织移动到新的父节点下")
    fun moveTo(
        @Parameter(description = "子组织ID") @PathVariable("childId") childId: String,
        @Valid @RequestBody req: MoveReq
    ): Boolean {
        val child = requireOrganization(childId)
        val target = req.targetParentId?.let { requireOrganization(it) }
        requireSameTenant(child)
        target?.let { requireSameTenant(it) }

        val internalChildId = child.internalId ?: throw IllegalStateException("组织内部ID为空: $childId")
        val internalTargetParentId = target?.let { it.internalId ?: organizationNotFound() }
        return organizationService.moveTo(internalTargetParentId, internalChildId)
    }

    /**
     * 移动节点到目标节点之前
     */
    @PostMapping("/{sourceId}/move-before")
    @RequiresPermission(value = ["tenant:organization:update"])
    @Operation(summary = "移动到目标之前", description = "将组织移动到目标节点之前")
    fun moveBefore(
        @Parameter(description = "源组织ID") @PathVariable("sourceId") sourceId: String,
        query: MoveBeforeQuery
    ): Boolean {
        val source = requireOrganization(sourceId)
        val target = requireOrganization(query.targetId)
        requireSameTenant(source)
        requireSameTenant(target)

        val internalSourceId = source.internalId ?: throw IllegalStateException("组织内部ID为空: $sourceId")
        val internalTargetId = target.internalId ?: organizationNotFound()
        return organizationService.moveBefore(internalTargetId, internalSourceId)
    }

    /**
     * 移动节点到目标节点之后
     */
    @PostMapping("/{sourceId}/move-after")
    @RequiresPermission(value = ["tenant:organization:update"])
    @Operation(summary = "移动到目标之后", description = "将组织移动到目标节点之后")
    fun moveAfter(
        @Parameter(description = "源组织ID") @PathVariable("sourceId") sourceId: String,
        query: MoveAfterQuery
    ): Boolean {
        val source = requireOrganization(sourceId)
        val target = requireOrganization(query.targetId)
        requireSameTenant(source)
        requireSameTenant(target)

        val internalSourceId = source.internalId ?: throw IllegalStateException("组织内部ID为空: $sourceId")
        val internalTargetId = target.internalId ?: organizationNotFound()
        return organizationService.moveAfter(internalTargetId, internalSourceId)
    }

    // ========== 高级操作 ==========

    /**
     * 合并组织
     */
    @PostMapping("/merge")
    @RequiresPermission(value = ["tenant:organization:update"])
    @Operation(summary = "合并组织", description = "将源组织合并到目标组织")
    fun merge(@Valid @RequestBody req: MergeReq): Boolean {
        val target = resolveOrganization(req.targetId) ?: organizationNotFound()
        val source = resolveOrganization(req.sourceId) ?: organizationNotFound()
        requireSameTenant(target)
        requireSameTenant(source)

        val internalTargetId = target.internalId ?: throw IllegalStateException("组织内部ID为空: ${req.targetId}")
        val internalSourceId = source.internalId ?: throw IllegalStateException("组织内部ID为空: ${req.sourceId}")
        return organizationService.merge(internalTargetId, internalSourceId)
    }

    /**
     * 拆分组织
     */
    @PostMapping("/{orgId}/split")
    @RequiresPermission(value = ["tenant:organization:update"])
    @Operation(summary = "拆分组织", description = "将组织拆分为多个组织")
    fun split(
        @Parameter(description = "组织ID") @PathVariable("orgId") orgId: String,
        @RequestBody newNames: List<String>
    ): PageResult<OrganizationResp> {
        val org = requireOrganization(orgId)
        val internalId = org.internalId ?: throw IllegalStateException("组织内部ID为空: $orgId")

        requireSameTenant(org)
        return (organizationService.split(internalId, newNames)).toPageAll()
    }

    // ========== 成员管理 ==========

    /**
     * 获取组织成员
     */
    @GetMapping("/{orgId}/members")
    @RequiresDataPermission(orgArgIndex = 0)
    @Operation(summary = "获取组织成员", description = "获取组织的所有成员（DEPT/CUSTOM 数据范围下校验组织可见性）")
    fun getMembers(
        @Parameter(description = "组织ID") @PathVariable("orgId") orgId: String
    ): PageResult<MembershipResp> {
        val spaceId = RequestContext.getSpaceId()
            ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无法确定当前空间")
        val org = requireOrganization(orgId)
        val internalId = org.internalId ?: throw IllegalStateException("组织内部ID为空: $orgId")

        requireSameTenant(org)
        return (organizationService.getMembers(internalId, spaceId)).toPageAll()
    }

    /**
     * 添加成员
     */
    @PostMapping("/{orgId}/members/{membershipId}")
    @RequiresPermission(value = ["tenant:organization:update"])
    @Operation(summary = "添加成员", description = "将成员添加到组织")
    fun addMember(
        @Parameter(description = "组织ID") @PathVariable("orgId") orgId: String,
        @Parameter(description = "成员关系UUID") @PathVariable("membershipId") membershipId: String,
        @Parameter(description = "是否主部门") @RequestParam(defaultValue = "false") isPrimary: Boolean,
        @Parameter(description = "职位名称") @RequestParam(required = false) positionTitle: String?
    ): Boolean {
        val spaceId = RequestContext.getSpaceId()
            ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无法确定当前空间")
        val org = requireOrganization(orgId)
        val orgIdLong = org.internalId ?: throw IllegalStateException("组织内部ID为空: $orgId")
        val membershipIdLong = resolveMembershipInternalIdOrThrow(membershipId)

        requireSameTenant(org)
        return organizationService.addMember(orgIdLong, membershipIdLong, spaceId, isPrimary, positionTitle)
    }

    /**
     * 移除成员
     */
    @DeleteMapping("/{orgId}/members/{membershipId}")
    @RequiresPermission(value = ["tenant:organization:delete"])
    @Operation(summary = "移除成员", description = "从组织移除成员")
    fun removeMember(
        @Parameter(description = "组织ID") @PathVariable("orgId") orgId: String,
        @Parameter(description = "成员关系UUID") @PathVariable("membershipId") membershipId: String
    ): Boolean {
        val spaceId = RequestContext.getSpaceId()
            ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无法确定当前空间")
        val org = requireOrganization(orgId)
        val orgIdLong = org.internalId ?: throw IllegalStateException("组织内部ID为空: $orgId")
        val membershipIdLong = resolveMembershipInternalIdOrThrow(membershipId)

        requireSameTenant(org)
        return organizationService.removeMember(orgIdLong, membershipIdLong, spaceId)
    }

    // ========== 配额管理 ==========

    /**
     * 检查配额
     */
    @GetMapping("/{orgId}/quota/check")
    @Operation(summary = "检查配额", description = "检查组织配额是否超限")
    fun checkQuota(
        @Parameter(description = "组织ID") @PathVariable("orgId") orgId: String
    ): Boolean {
        val org = requireOrganization(orgId)
        val internalId = org.internalId ?: throw IllegalStateException("组织内部ID为空: $orgId")

        requireSameTenant(org)
        return organizationService.checkQuota(internalId)
    }

    /**
     * 获取配额使用情况
     */
    @GetMapping("/{orgId}/quota/usage")
    @Operation(summary = "获取配额使用情况", description = "获取组织的配额使用详情")
    fun getQuotaUsage(
        @Parameter(description = "组织ID") @PathVariable("orgId") orgId: String
    ): OrganizationQuotaUsage {
        val org = requireOrganization(orgId)
        val internalId = org.internalId ?: throw IllegalStateException("组织内部ID为空: $orgId")

        requireSameTenant(org)
        return organizationService.getQuotaUsage(internalId)
    }

    // ========== 统计查询 ==========

    /**
     * 获取组织统计信息
     */
    @GetMapping("/statistics")
    @Operation(summary = "组织统计", description = "获取组织的统计数据")
    fun getStatistics(
        query: GetStatisticsQuery
    ): OrganizationStatistics {
        val targetTenantId = resolveTenantInternalId(resolveTenantId(query.tenantId))
        return organizationService.getStatistics(targetTenantId)
    }

    /**
     * 刷新组织树缓存
     */
    @PostMapping("/cache/refresh")
    @RequiresPermission(value = ["tenant:organization:update"])
    @Operation(summary = "刷新组织树缓存", description = "刷新组织架构树缓存")
    fun refreshTreeCache(
        query: RefreshTreeCacheQuery
    ) {
        val targetTenantId = resolveTenantInternalId(resolveTenantId(query.tenantId))
        organizationService.refreshTreeCache(targetTenantId)
    }
}
