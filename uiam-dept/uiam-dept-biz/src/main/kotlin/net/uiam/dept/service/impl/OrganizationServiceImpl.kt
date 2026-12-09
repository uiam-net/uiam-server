package net.uiam.dept.service.impl

import net.uiam.dept.domain.entity.OrgMembershipRelationEntity
import net.uiam.core.bridge.BridgeEntityChanged
import net.uiam.core.domain.enums.bridge.BridgeEntityType
import net.uiam.core.domain.enums.bridge.BridgeWritebackOperation
import net.uiam.core.bridge.IBridgeWritebackHook
import net.uiam.core.bridge.ISourceManagedGuard
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.resp.MembershipResp
import net.uiam.core.exception.throwError
import net.uiam.core.service.identity.IMembershipBaseService
import net.uiam.core.service.system.ITenantBaseService
import net.uiam.dept.domain.entity.OrganizationEntity
import net.uiam.dept.domain.enums.OrganizationTypeEnum
import net.uiam.dept.domain.req.CreateOrgReq
import net.uiam.dept.domain.req.UpdateOrgReq
import net.uiam.dept.domain.resp.*
import net.uiam.dept.repository.OrgMembershipRelationRepository
import net.uiam.dept.repository.OrganizationRepository
import net.uiam.dept.service.IOrganizationService
import net.uiam.dept.domain.validator.OrganizationValidator
import net.uiam.dept.domain.validator.ValidationResultModel
import org.slf4j.LoggerFactory
import org.springframework.beans.factory.ObjectProvider
import org.springframework.data.redis.core.RedisTemplate
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import java.time.OffsetDateTime
import java.util.concurrent.TimeUnit
import net.uiam.dept.domain.convert.toResp
import net.uiam.dept.domain.convert.requireOrganizationUuid

@Service
open class OrganizationServiceImpl(
    private val redisTemplate: RedisTemplate<String, Any>,
    private val organizationRepository: OrganizationRepository,
    private val orgMembershipRelationRepository: OrgMembershipRelationRepository,
    private val membershipBaseService: IMembershipBaseService,
    private val tenantBaseService: ITenantBaseService,
    // legacy ERP sidecar bridge：源端托管只读锁 + 回写钩子（Task 10 落实现）；可空以便裁剪部署与单测构造
    private val sourceManagedGuard: ISourceManagedGuard? = null,
    private val writebackHook: ObjectProvider<IBridgeWritebackHook>? = null
) : IOrganizationService {

    private val logger = LoggerFactory.getLogger(OrganizationServiceImpl::class.java)

    private val validator = OrganizationValidator(
        existsByCode = { tenantId, code, excludeId -> checkCodeExists(tenantId, code, excludeId) },
        existsById = { id -> organizationRepository.findOrganizationById(id) != null }
    )

    // ================================ uuid 解析 ================================

    private fun resolveTenantInternalId(uuid: String): Long =
        tenantBaseService.getByUuid(uuid)?.internalId
            ?: throwError(ErrorCodeEnum.TENANT_NOT_FOUND, "无效的租户: $uuid")

    private fun resolveOrgInternalId(uuid: String): Long =
        organizationRepository.findOrganizationByUuid(uuid)?.id
            ?: throwError(ErrorCodeEnum.ORGANIZATION_NOT_FOUND, "组织不存在: $uuid")

    private fun resolveLeaderInternalId(uuid: String): Long? =
        membershipBaseService.getByUuid(uuid)?.internalId

    /**
     * 校验失败 → 业务错误（R18 错误出口统一，映射表口径；仅失败分支生效）：
     * - org.code.duplicate（代码唯一性冲突）→ resource_already_exists（409，「已存在/重复」）；
     * - org.parent.not_found（move 引用的父组织查不到）→ organization_not_found（404，「按 id 查不到」）；
     * - 其余字段语义校验（长度/格式/类型/配额）→ validation_error（400）。
     */
    private fun throwValidationErrors(result: ValidationResultModel): Nothing {
        val duplicate = result.errors.firstOrNull { it.code == OrganizationValidator.ERROR_CODE_DUPLICATE }
        if (duplicate != null) {
            throwError(ErrorCodeEnum.RESOURCE_ALREADY_EXISTS, duplicate.message)
        }
        val missingParent = result.errors.firstOrNull { it.code == OrganizationValidator.ERROR_CODE_PARENT_NOT_FOUND }
        if (missingParent != null) {
            throwError(ErrorCodeEnum.ORGANIZATION_NOT_FOUND, missingParent.message)
        }
        throwError(ErrorCodeEnum.VALIDATION_ERROR, result.getErrorMessage())
    }

    companion object {
        private const val CACHE_KEY_TREE = "uiam:dept:tree:"
        private const val CACHE_KEY_ORG = "uiam:dept:org:"
        private const val CACHE_TTL_MINUTES = 30L
    }

    @Transactional
    override fun create(req: CreateOrgReq): OrganizationResp {
        val tenantInternalId = resolveTenantInternalId(req.tenantId)
        val parentInternalId = req.parentId?.let(::resolveOrgInternalId)
        val leaderInternalId = req.leaderId?.let(::resolveLeaderInternalId)
        logger.info("创建组织: tenantId={}, code={}, name={}", req.tenantId, req.code, req.name)
        return createInternal(
            tenantId = tenantInternalId,
            parentId = parentInternalId,
            type = req.type,
            code = req.code,
            name = req.name,
            description = req.description,
            leaderId = leaderInternalId,
            sortOrder = req.sortOrder ?: 0,
            quotaMaxUsers = req.quotaMaxUsers ?: 0,
            quotaMaxDepts = req.quotaMaxDepts ?: 0
        )
    }

    /** 内部创建（雪花 id 直传，供 [create] 与 [split] 共用）。 */
    private fun createInternal(
        tenantId: Long,
        parentId: Long?,
        type: OrganizationTypeEnum,
        code: String?,
        name: String,
        description: String?,
        leaderId: Long?,
        sortOrder: Int,
        quotaMaxUsers: Int,
        quotaMaxDepts: Int
    ): OrganizationResp {
        val org = OrganizationEntity(
            tenantId = tenantId,
            parentId = parentId,
            type = type,
            code = code,
            name = name,
            description = description,
            leaderId = leaderId,
            sortOrder = sortOrder,
            quotaMaxUsers = quotaMaxUsers,
            quotaMaxDepts = quotaMaxDepts
        )


        val validationResult = validator.validateForCreate(org)
        if (!validationResult.isValid) {
            throwValidationErrors(validationResult)
        }

        if (!org.code.isNullOrBlank() && checkCodeExists(org.tenantId!!, org.code!!, null)) {
            throwError(ErrorCodeEnum.RESOURCE_ALREADY_EXISTS, "组织代码已存在: ${org.code}")
        }

        val parent = org.parentId?.let { parentId ->
            getEntityById(parentId) ?: throwError(ErrorCodeEnum.ORGANIZATION_NOT_FOUND, "父组织不存在: $parentId")
        }

        val parentPath = parent?.let(::requireHierarchyPath)
        org.level = (parent?.level ?: -1) + 1
        if ((org.level ?: 0) > 10) {
            throwError(ErrorCodeEnum.OPERATION_NOT_ALLOWED, "组织层级深度不能超过10层")
        }

        val now = OffsetDateTime.now()
        org.status = org.status ?: 1
        org.createdAt = now
        org.updatedAt = now

        organizationRepository.insertOrganization(org)
        val internalId = org.id ?: throw IllegalStateException("组织内部ID为空")
        org.parentPath = parentPath
        org.path = if (parentPath != null) "$parentPath$internalId/" else "/$internalId/"
        org.treePath = org.path
        organizationRepository.updateOrganization(org)

        clearTreeCache(org.tenantId!!)

        // legacy ERP sidecar bridge：org upsert 回写（组织为租户级对象）
        publishOrgUpsert(org)

        logger.info("组织创建成功: id={}, path={}", internalId, org.path)
        return toResp(org)
    }

    @Transactional
    override fun update(id: Long, req: UpdateOrgReq): OrganizationResp {
        logger.info("更新组织: id={}, name={}", id, req.name)

        val org = getEntityById(id) ?: throwError(ErrorCodeEnum.ORGANIZATION_NOT_FOUND, "组织不存在: $id")

        // legacy ERP sidecar bridge：源端托管组织只读（同步管线自身经 BridgeSyncContext 放行）
        sourceManagedGuard?.assertWritable(BridgeEntityType.ORG, listOf(id))

        org.apply {
            name = req.name ?: name
            description = req.description ?: description
            sortOrder = req.sortOrder ?: sortOrder
            status = req.status ?: status
            leaderId = req.leaderId?.let(::resolveLeaderInternalId) ?: leaderId
            quotaMaxUsers = req.quotaMaxUsers ?: quotaMaxUsers
            quotaMaxDepts = req.quotaMaxDepts ?: quotaMaxDepts
            updatedAt = OffsetDateTime.now()
        }

        val validationResult = validator.validateForUpdate(org)
        if (!validationResult.isValid) {
            throwValidationErrors(validationResult)
        }

        organizationRepository.updateOrganization(org)
        clearTreeCache(org.tenantId!!)
        clearOrgCache(id)

        publishOrgUpsert(org)

        logger.info("组织更新成功: id={}", id)
        return toResp(org)
    }

    @Transactional
    override fun delete(id: Long): Boolean {
        logger.info("删除组织: id={}", id)

        val org = getEntityById(id) ?: throwError(ErrorCodeEnum.ORGANIZATION_NOT_FOUND, "组织不存在: $id")

        // legacy ERP sidecar bridge：源端托管组织只读（同步管线自身经 BridgeSyncContext 放行）
        sourceManagedGuard?.assertWritable(BridgeEntityType.ORG, listOf(id))

        if (organizationRepository.countChildOrganizations(id) > 0) {
            throwError(ErrorCodeEnum.OPERATION_NOT_ALLOWED, "组织下有子节点，不能删除（请先删除或移动子节点）")
        }

        org.deletedAt = OffsetDateTime.now()
        org.updatedAt = org.deletedAt
        organizationRepository.updateOrganization(org)

        clearTreeCache(org.tenantId!!)
        clearOrgCache(id)

        // legacy ERP sidecar bridge：org delete 回写（merge 的源组织经 delete(sourceId) 同样走到这里）
        publishOrgDelete(org)

        logger.info("组织删除成功: id={}", id)
        return true
    }

    override fun getById(id: Long): OrganizationResp? {
        return getEntityById(id)?.let(::toResp)
    }

    override fun getByUuid(uuid: String): OrganizationResp? {
        return organizationRepository.findOrganizationByUuid(uuid)?.let(::toResp)
    }

    fun getEntityById(id: Long): OrganizationEntity? {
        val cacheKey = "$CACHE_KEY_ORG$id"
        val cached = redisTemplate.opsForValue().get(cacheKey)
        if (cached is OrganizationEntity) {
            return cached
        }

        val org = organizationRepository.findOrganizationById(id)
        if (org != null) {
            redisTemplate.opsForValue().set(cacheKey, org, CACHE_TTL_MINUTES, TimeUnit.MINUTES)
        }

        return org
    }

    override fun getByCode(tenantId: Long, code: String): OrganizationResp? {
        return getEntityByCode(tenantId, code)?.let(::toResp)
    }

    fun getEntityByCode(tenantId: Long, code: String): OrganizationEntity? {
        return organizationRepository.findOrganizationByCode(tenantId, code)
    }

    override fun getTree(tenantId: Long): List<OrganizationTreeNode> {
        logger.info("获取组织树: tenantId={}", tenantId)

        val cacheKey = "$CACHE_KEY_TREE$tenantId"
        val cached = redisTemplate.opsForValue().get(cacheKey)
        if (cached is List<*>) {
            @Suppress("UNCHECKED_CAST")
            return cached as List<OrganizationTreeNode>
        }

        val all = organizationRepository.listOrganizationsByTenant(tenantId)
        val nodeMap = all.associate { entity ->
            val internalId = entity.id ?: throw IllegalStateException("组织ID不能为空")
            internalId to toTreeNode(entity)
        }
        val rootNodes = mutableListOf<OrganizationTreeNode>()

        all.forEach { org ->
            val internalId = org.id ?: return@forEach
            val node = nodeMap.getValue(internalId)
            if (org.parentId == null) {
                rootNodes.add(node)
            } else {
                val parentNode = org.parentId?.let(nodeMap::get)
                if (parentNode != null && parentNode.children is MutableList) {
                    (parentNode.children as MutableList<OrganizationTreeNode>).add(node)
                    parentNode.hasChildren = true
                }
            }
        }

        redisTemplate.opsForValue().set(cacheKey, rootNodes, CACHE_TTL_MINUTES, TimeUnit.MINUTES)

        logger.info("组织树构建完成: tenantId={}, rootNodes={}", tenantId, rootNodes.size)
        return rootNodes
    }

    override fun getChildren(parentId: Long): List<OrganizationResp> {
        return organizationRepository.listChildren(parentId).map(::toResp)
    }

    override fun getDescendants(orgId: Long): List<OrganizationResp> {
        val org = getEntityById(orgId) ?: throwError(ErrorCodeEnum.ORGANIZATION_NOT_FOUND, "组织不存在: $orgId")
        val path = requireHierarchyPath(org)
        return organizationRepository.listDescendants(path, orgId).map(::toResp)
    }

    override fun getAncestors(orgId: Long): List<OrganizationResp> {
        val org = getEntityById(orgId) ?: throwError(ErrorCodeEnum.ORGANIZATION_NOT_FOUND, "组织不存在: $orgId")
        val path = requireHierarchyPath(org)
        val ancestorIds = path.split("/")
            .filter { it.isNotEmpty() }
            .dropLast(1)
            .map { it.toLongOrNull() ?: throw IllegalArgumentException("无效的祖先ID: $it") }
        return organizationRepository.listAncestors(ancestorIds).map(::toResp)
    }

    @Transactional
    override fun moveTo(parentId: Long?, childId: Long): Boolean {
        logger.info("移动组织: parentId={}, childId={}", parentId, childId)

        val validationResult = validator.validateMove(parentId, childId)
        if (!validationResult.isValid) {
            throwValidationErrors(validationResult)
        }

        if (parentId != null && isDescendant(childId, parentId)) {
            throwError(ErrorCodeEnum.OPERATION_NOT_ALLOWED, "不能移动到自己的子孙节点")
        }

        val child = getEntityById(childId) ?: throwError(ErrorCodeEnum.ORGANIZATION_NOT_FOUND, "子组织不存在: $childId")

        // legacy ERP sidecar bridge：源端托管组织只读（被移动的子组织）
        sourceManagedGuard?.assertWritable(BridgeEntityType.ORG, listOf(childId))

        val parent = parentId?.let { getEntityById(it) }

        val oldPath = requireHierarchyPath(child)
        val oldLevel = child.level ?: 0
        val parentPath = parent?.let(::requireHierarchyPath)
        val newPath = if (parentPath != null) "$parentPath$childId/" else "/$childId/"
        val newLevel = (parent?.level ?: -1) + 1

        child.parentId = parentId
        child.parentPath = parentPath
        child.path = newPath
        child.treePath = newPath
        child.level = newLevel
        child.updatedAt = OffsetDateTime.now()
        organizationRepository.updateOrganization(child)

        if (oldPath != newPath) {
            val levelDelta = newLevel - oldLevel
            organizationRepository.updateDescendantsPath(oldPath, newPath, levelDelta)
        }

        clearTreeCache(child.tenantId!!)
        clearOrgCache(childId)

        // legacy ERP sidecar bridge：被移动子组织的父级变化 → org upsert 回写
        publishOrgUpsert(child)

        logger.info("组织移动成功: id={}, oldPath={}, newPath={}", childId, oldPath, newPath)
        return true
    }

    override fun moveBefore(targetId: Long, sourceId: Long): Boolean {
        // 未实现能力走统一业务错误出口（501 not_implemented），不再抛 NotImplementedError
        throwError(ErrorCodeEnum.NOT_IMPLEMENTED, "moveBefore 尚未实现")
    }

    override fun moveAfter(targetId: Long, sourceId: Long): Boolean {
        throwError(ErrorCodeEnum.NOT_IMPLEMENTED, "moveAfter 尚未实现")
    }

    @Transactional
    override fun merge(targetId: Long, sourceId: Long): Boolean {
        logger.info("合并组织: targetId={}, sourceId={}", targetId, sourceId)

        val target = getEntityById(targetId) ?: throwError(ErrorCodeEnum.ORGANIZATION_NOT_FOUND, "目标组织不存在: $targetId")
        val source = getEntityById(sourceId) ?: throwError(ErrorCodeEnum.ORGANIZATION_NOT_FOUND, "源组织不存在: $sourceId")

        // legacy ERP sidecar bridge：源端托管组织只读（合并双方，任一托管即拒绝）
        sourceManagedGuard?.assertWritable(BridgeEntityType.ORG, listOf(targetId, sourceId))

        if (target.tenantId != source.tenantId) {
            // 跨租户守卫与 BaseController.validateTenantAccess 同码（tenant_mismatch 403）：
            // target/source 均为调用方提供的值，不构成第三方存在性预言机，文案可回显
            throwError(ErrorCodeEnum.TENANT_MISMATCH, "不能跨租户合并组织")
        }

        val targetPath = requireHierarchyPath(target)
        val children = organizationRepository.listChildren(sourceId)
        children.forEach { child ->
            val childId = child.id ?: throw IllegalStateException("组织ID不能为空")
            val oldChildPath = requireHierarchyPath(child)
            val oldChildLevel = child.level ?: 0
            val newChildPath = "$targetPath$childId/"
            val newChildLevel = (target.level ?: 0) + 1

            child.parentId = targetId
            child.parentPath = targetPath
            child.path = newChildPath
            child.treePath = newChildPath
            child.level = newChildLevel
            child.updatedAt = OffsetDateTime.now()
            organizationRepository.updateOrganization(child)

            if (oldChildPath != newChildPath) {
                organizationRepository.updateDescendantsPath(oldChildPath, newChildPath, newChildLevel - oldChildLevel)
            }
            clearOrgCache(childId)
        }

        delete(sourceId)
        clearTreeCache(target.tenantId!!)

        // legacy ERP sidecar bridge：合并后目标组织内容变化 → org upsert 回写
        // （源组织的 delete 事件由上方 delete(sourceId) 投递，避免同一事务重复事件）
        publishOrgUpsert(target)

        logger.info("组织合并成功: target={}, source={}", targetId, sourceId)
        return true
    }

    @Transactional
    override fun split(orgId: Long, newNames: List<String>): List<OrganizationResp> {
        logger.info("拆分组织: orgId={}, count={}", orgId, newNames.size)

        val org = getEntityById(orgId) ?: throwError(ErrorCodeEnum.ORGANIZATION_NOT_FOUND, "组织不存在: $orgId")

        // legacy ERP sidecar bridge：源端托管组织只读（拆分的宿主组织）
        sourceManagedGuard?.assertWritable(BridgeEntityType.ORG, listOf(orgId))

        val newOrgs = mutableListOf<OrganizationResp>()
        newNames.forEach { name ->
            newOrgs += createInternal(
                tenantId = org.tenantId!!,
                parentId = org.parentId,
                type = org.type ?: OrganizationTypeEnum.DEPARTMENT,
                code = null,
                name = name,
                description = org.description,
                leaderId = org.leaderId,
                sortOrder = org.sortOrder ?: 0,
                quotaMaxUsers = org.quotaMaxUsers ?: 0,
                quotaMaxDepts = org.quotaMaxDepts ?: 0
            )
        }

        logger.info("组织拆分成功: orgId={}, newOrgs={}", orgId, newOrgs.size)
        return newOrgs
    }

    override fun getMembers(orgId: Long, spaceId: Long): List<MembershipResp> {
        val membershipIds = orgMembershipRelationRepository.findMembershipIdsByOrg(orgId, spaceId)
        if (membershipIds.isEmpty()) {
            return emptyList()
        }
        return membershipIds.mapNotNull(membershipBaseService::getById)
    }

    @Transactional
    override fun addMember(orgId: Long, membershipId: Long, spaceId: Long, isPrimary: Boolean, positionTitle: String?): Boolean {
        val org = getEntityById(orgId)
            ?: throwError(ErrorCodeEnum.ORGANIZATION_NOT_FOUND, "组织不存在: $orgId")
        val membership = membershipBaseService.getById(membershipId)
            ?: throwError(ErrorCodeEnum.MEMBERSHIP_NOT_FOUND, "成员不存在: $membershipId")

        // legacy ERP sidecar bridge：源端托管成员只读（组织被托管不影响 native 成员进出）
        sourceManagedGuard?.assertWritable(BridgeEntityType.USER, listOfNotNull(membershipId))

        if (isPrimary) {
            orgMembershipRelationRepository.listRelationsByMembership(membershipId, spaceId)
                .filter { it.isPrimary }
                .forEach { relation ->
                    relation.isPrimary = false
                    relation.updatedAt = OffsetDateTime.now()
                    orgMembershipRelationRepository.updateRelation(relation)
                }
        }

        val existing = orgMembershipRelationRepository.findRelation(orgId, membershipId)
        if (existing != null) {
            existing.isPrimary = isPrimary
            existing.positionTitle = positionTitle
            existing.updatedAt = OffsetDateTime.now()
            orgMembershipRelationRepository.updateRelation(existing)
            return true
        }

        val relation = OrgMembershipRelationEntity(
            orgId = orgId,
            membershipId = membershipId,
            tenantId = membership.internalTenantId ?: org.tenantId ?: 0L,
            spaceId = spaceId,
            isPrimary = isPrimary,
            positionTitle = positionTitle,
            joinedAt = OffsetDateTime.now(),
            createdAt = OffsetDateTime.now(),
            updatedAt = OffsetDateTime.now()
        )
        orgMembershipRelationRepository.insertRelation(relation)
        return true
    }

    @Transactional
    override fun removeMember(orgId: Long, membershipId: Long, spaceId: Long): Boolean {
        // legacy ERP sidecar bridge：源端托管成员只读（组织被托管不影响 native 成员进出）
        sourceManagedGuard?.assertWritable(BridgeEntityType.USER, listOf(membershipId))

        val relation = orgMembershipRelationRepository.findRelation(orgId, membershipId, spaceId) ?: return false
        orgMembershipRelationRepository.deleteRelation(relation.id ?: return false)
        return true
    }

    @Transactional
    override fun transferMember(membershipId: Long, fromOrgId: Long, toOrgId: Long, spaceId: Long): Boolean {
        // legacy ERP sidecar bridge：源端托管成员只读（组织被托管不影响 native 成员进出）
        sourceManagedGuard?.assertWritable(BridgeEntityType.USER, listOf(membershipId))

        getEntityById(toOrgId)
            ?: throwError(ErrorCodeEnum.ORGANIZATION_NOT_FOUND, "目标组织不存在: $toOrgId")

        val oldRelation = orgMembershipRelationRepository.findRelation(fromOrgId, membershipId, spaceId)
        removeMember(fromOrgId, membershipId, spaceId)
        addMember(
            orgId = toOrgId,
            membershipId = membershipId,
            spaceId = spaceId,
            isPrimary = oldRelation?.isPrimary ?: false,
            positionTitle = oldRelation?.positionTitle
        )
        return true
    }

    @Transactional
    override fun setPrimaryOrg(membershipId: Long, orgId: Long, spaceId: Long): Boolean {
        // legacy ERP sidecar bridge：源端托管成员只读（组织被托管不影响 native 成员进出）
        sourceManagedGuard?.assertWritable(BridgeEntityType.USER, listOf(membershipId))

        val relations = orgMembershipRelationRepository.listRelationsByMembership(membershipId, spaceId)
        relations.forEach { relation ->
            if (relation.isPrimary) {
                relation.isPrimary = false
                relation.updatedAt = OffsetDateTime.now()
                orgMembershipRelationRepository.updateRelation(relation)
            }
        }

        val target = relations.find { it.orgId == orgId }
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "成员不属于该组织")
        target.isPrimary = true
        target.updatedAt = OffsetDateTime.now()
        orgMembershipRelationRepository.updateRelation(target)
        return true
    }

    override fun getOrganizationsByMembership(membershipId: Long, spaceId: Long): List<OrganizationResp> {
        val orgIds = orgMembershipRelationRepository.findOrgIdsByMembership(membershipId, spaceId)
        if (orgIds.isEmpty()) {
            return emptyList()
        }
        return orgIds.mapNotNull(::getById)
    }

    override fun getInheritedPermissions(orgId: Long): Set<Any> {
        throwError(ErrorCodeEnum.NOT_IMPLEMENTED, "getInheritedPermissions 尚未实现，需要Permission模块支持")
    }

    override fun getDataScope(orgId: Long): DataScope {
        val org = getEntityById(orgId) ?: throwError(ErrorCodeEnum.ORGANIZATION_NOT_FOUND, "组织不存在: $orgId")
        return DataScope.deptAndSub(orgId.toString(), requireHierarchyPath(org))
    }

    override fun checkQuota(orgId: Long): Boolean {
        return !getQuotaUsage(orgId).isExceeded
    }

    override fun getQuotaUsage(orgId: Long): OrganizationQuotaUsage {
        val org = getEntityById(orgId) ?: throwError(ErrorCodeEnum.ORGANIZATION_NOT_FOUND, "组织不存在: $orgId")
        val usage = OrganizationQuotaUsage().apply {
            this.orgId = requireOrganizationUuid(org)
            orgName = org.name
            quotaMaxUsers = org.quotaMaxUsers ?: 0
            quotaMaxDepts = org.quotaMaxDepts ?: 0
        }

        usage.currentUsers = orgMembershipRelationRepository.countMembershipsByOrg(orgId)
        usage.currentDepts = organizationRepository.countChildOrganizations(orgId)

        if (usage.quotaMaxUsers > 0) {
            usage.usersUsagePercent = (usage.currentUsers.toDouble() / usage.quotaMaxUsers) * 100
            usage.isUsersExceeded = usage.currentUsers > usage.quotaMaxUsers
        }

        if (usage.quotaMaxDepts > 0) {
            usage.deptsUsagePercent = (usage.currentDepts.toDouble() / usage.quotaMaxDepts) * 100
            usage.isDeptsExceeded = usage.currentDepts > usage.quotaMaxDepts
        }

        return usage
    }

    override fun getStatistics(tenantId: Long): OrganizationStatistics {
        logger.info("获取组织统计: tenantId={}", tenantId)

        val stats = OrganizationStatistics()
        stats.total = organizationRepository.countOrganizations(tenantId)
        stats.byType = organizationRepository.countOrganizationsByType(tenantId)
            .mapNotNull { (key, value) -> OrganizationTypeEnum.fromString(key)?.let { it to value } }
            .toMap()
        stats.maxLevel = organizationRepository.findMaxLevel(tenantId) ?: 0
        stats.totalUsers = orgMembershipRelationRepository.countMembershipsByTenant(tenantId)
        stats.activeCount = organizationRepository.countActiveOrganizations(tenantId)
        stats.disabledCount = stats.total - stats.activeCount
        stats.rootCount = organizationRepository.countRootOrganizations(tenantId)
        stats.leafCount = organizationRepository.countLeafOrganizations(tenantId)
        stats.avgUsersPerOrg = if (stats.total > 0) {
            stats.totalUsers.toDouble() / stats.total
        } else {
            0.0
        }

        logger.info("组织统计完成: tenantId={}, total={}", tenantId, stats.total)
        return stats
    }

    override fun refreshTreeCache(tenantId: Long) {
        clearTreeCache(tenantId)
        getTree(tenantId)
    }

    private fun toResp(entity: OrganizationEntity): OrganizationResp {
        return enrichHierarchy(entity).toResp(
            resolveTenantUuid = { tenantId -> tenantBaseService.getById(tenantId)?.id },
            resolveOrganizationUuid = { orgId -> resolveOrganizationUuid(orgId) },
            resolveLeaderUuid = { leaderId -> membershipBaseService.getById(leaderId)?.id }
        )
    }

    private fun toTreeNode(org: OrganizationEntity): OrganizationTreeNode {
        val enriched = enrichHierarchy(org)
        return OrganizationTreeNode().apply {
            id = enriched.uuid
            name = enriched.name
            code = enriched.code
            type = enriched.type?.let { OrganizationTypeEnum.valueOf(it.name) }
            level = enriched.level
            parentId = enriched.parentId?.let(::resolveOrganizationUuid)
            sortOrder = enriched.sortOrder
            status = enriched.status
            leaderId = enriched.leaderId?.let { membershipBaseService.getById(it)?.id }
            hasChildren = false
        }
    }

    private fun resolveOrganizationUuid(id: Long): String? {
        return organizationRepository.findOrganizationById(id)?.uuid
    }

    private fun enrichHierarchy(entity: OrganizationEntity): OrganizationEntity {
        val internalId = entity.id ?: return entity
        val parentPath = entity.parentId?.let { parentId ->
            getEntityById(parentId)?.let(::requireHierarchyPath)
        }
        if (entity.path.isNullOrBlank()) {
            entity.path = if (parentPath != null) "$parentPath$internalId/" else "/$internalId/"
        }
        if (entity.parentId != null && entity.parentPath.isNullOrBlank()) {
            entity.parentPath = parentPath
        }
        if (entity.treePath.isNullOrBlank()) {
            entity.treePath = entity.path
        }
        return entity
    }

    private fun requireHierarchyPath(entity: OrganizationEntity): String {
        return enrichHierarchy(entity).path
            ?: throw IllegalStateException("组织路径为空: ${entity.id ?: "unknown"}")
    }

    private fun isDescendant(ancestorId: Long, descendantId: Long): Boolean {
        val ancestor = getEntityById(ancestorId) ?: return false
        val descendant = getEntityById(descendantId) ?: return false
        val ancestorPath = requireHierarchyPath(ancestor)
        val descendantPath = requireHierarchyPath(descendant)
        return descendantPath.startsWith(ancestorPath) && descendantPath != ancestorPath
    }

    private fun checkCodeExists(tenantId: Long, code: String, excludeId: Long?): Boolean {
        return organizationRepository.countCodeConflicts(tenantId, code, excludeId) > 0
    }

    // ================================ 回写事件（legacy ERP sidecar bridge） ================================

    /**
     * ORG upsert 回写事件（写成功后、同一事务内投递；钩子缺席/失败绝不影响主流程）。
     * 组织为租户级对象，事件 spaceId 恒 null。载荷为内存 map（wire 键名），只投递不落库不落日志。
     */
    private fun publishOrgUpsert(org: OrganizationEntity) {
        val tenantId = org.tenantId ?: return
        val internalId = org.id ?: return
        val payload = buildMap<String, Any?> {
            put("code", org.code)
            put("name", org.name)
            org.parentId?.let { parentId ->
                getEntityById(parentId)?.code?.let { parentCode -> put("parent_code", parentCode) }
            }
            org.leaderId?.let { leaderId ->
                membershipBaseService.getById(leaderId)?.username?.let { leaderUsername ->
                    put("leader_username", leaderUsername)
                }
            }
            put("status", org.status)
        }
        runCatching {
            writebackHook?.ifAvailable?.onEntityChanged(
                BridgeEntityChanged(
                    entityType = BridgeEntityType.ORG,
                    operation = BridgeWritebackOperation.UPSERT,
                    tenantId = tenantId,
                    spaceId = null,
                    internalId = internalId,
                    payload = payload
                )
            )
        }.onFailure {
            logger.warn("org 回写事件投递失败（不影响主流程）: internalId={}, err={}", internalId, it.message)
        }
    }

    /** ORG delete 回写事件（软删后投递；载荷只含 code/name）。 */
    private fun publishOrgDelete(org: OrganizationEntity) {
        val tenantId = org.tenantId ?: return
        val internalId = org.id ?: return
        runCatching {
            writebackHook?.ifAvailable?.onEntityChanged(
                BridgeEntityChanged(
                    entityType = BridgeEntityType.ORG,
                    operation = BridgeWritebackOperation.DELETE,
                    tenantId = tenantId,
                    spaceId = null,
                    internalId = internalId,
                    payload = mapOf("code" to org.code, "name" to org.name)
                )
            )
        }.onFailure {
            logger.warn("org 回写事件投递失败（不影响主流程）: internalId={}, err={}", internalId, it.message)
        }
    }

    private fun clearTreeCache(tenantId: Long) {
        redisTemplate.delete("$CACHE_KEY_TREE$tenantId")
        logger.debug("清除组织树缓存: tenantId={}", tenantId)
    }

    private fun clearOrgCache(orgId: Long) {
        redisTemplate.delete("$CACHE_KEY_ORG$orgId")
        logger.debug("清除组织缓存: orgId={}", orgId)
    }
}
