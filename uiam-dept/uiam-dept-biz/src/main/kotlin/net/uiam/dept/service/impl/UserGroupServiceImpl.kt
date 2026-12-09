package net.uiam.dept.service.impl

import org.jooq.Condition
import org.jooq.SortField
import net.uiam.authz.domain.entity.RoleEntity
import net.uiam.authz.domain.entity.SubjectRoleEntity
import net.uiam.authz.domain.enums.RoleSourceEnum
import net.uiam.authz.domain.enums.SubjectTypeEnum
import net.uiam.authz.repository.RoleRepository
import net.uiam.authz.repository.SubjectRoleRepository
import net.uiam.core.bridge.ISourceManagedGuard
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.enums.bridge.BridgeEntityType
import tech.zhenbei.unilibs.rest.pagination.PageResult
import net.uiam.core.exception.throwError
import net.uiam.core.service.identity.IMembershipBaseService
import net.uiam.core.service.system.ITenantBaseService
import net.uiam.core.service.user.ISpaceService
import net.uiam.dept.domain.entity.UserGroupMemberEntity
import net.uiam.dept.domain.entity.UserGroupEntity
import net.uiam.dept.domain.req.CreateUserGroupReq
import net.uiam.dept.domain.req.UpdateUserGroupReq
import net.uiam.dept.domain.resp.GroupRoleItemResp
import net.uiam.dept.domain.resp.UserGroupMemberResp
import net.uiam.dept.domain.resp.UserGroupResp
import net.uiam.dept.service.IUserGroupService
import net.uiam.dept.repository.UserGroupMemberRepository
import net.uiam.dept.repository.UserGroupRepository
import org.slf4j.LoggerFactory
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import java.time.OffsetDateTime

/**
 * 用户组服务实现
 *
 * @author UIAM Team
 * @since 2026-03-21
 */
@Service
open class UserGroupServiceImpl(
    private val userGroupRepository: UserGroupRepository,
    private val userGroupMemberRepository: UserGroupMemberRepository,
    private val subjectRoleRepository: SubjectRoleRepository,
    private val roleRepository: RoleRepository,
    private val tenantBaseService: ITenantBaseService,
    private val spaceService: ISpaceService,
    private val membershipBaseService: IMembershipBaseService,
    private val sourceManagedGuard: ISourceManagedGuard? = null,
) : IUserGroupService {

    private val logger = LoggerFactory.getLogger(UserGroupServiceImpl::class.java)

    // ========== CRUD 基础操作实现 ==========

    @Transactional
    override fun create(req: CreateUserGroupReq): UserGroupResp {
        logger.info("创建用户组: tenantId={}, code={}, name={}",
            req.tenantId, req.code, req.name)

        // 1. 检查代码唯一性（tenantId 为 uuid；缺省回退会话租户）
        val requestTenantId = req.tenantId?.let {
            tenantBaseService.getByUuid(it)?.internalId
                ?: throwError(ErrorCodeEnum.TENANT_NOT_FOUND, "无效的租户: $it")
        } ?: RequestContext.getTenantId()
        if (!req.code.isNullOrBlank() && requestTenantId != null) {
            val existing = getByCode(requestTenantId, req.code)
            if (existing != null) {
                throwError(ErrorCodeEnum.RESOURCE_ALREADY_EXISTS, "用户组代码已存在: ${req.code}")
            }
        }

        // 2. 创建实体
        val entity = UserGroupEntity().apply {
            tenantId = requestTenantId
            spaceId = resolveOptionalSpaceInternalId(req.spaceId) ?: RequestContext.getSpaceId()
                ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无法确定所属空间")
            code = req.code
            name = req.name
            description = req.description
            type = req.type ?: "static"
            status = req.status ?: 1
        }

        // 3. 保存
        userGroupRepository.insertGroup(entity)

        logger.info("用户组创建成功: id={}, code={}", entity.id, entity.code)
        return toResp(entity)
    }

    @Transactional
    override fun updateByUuid(uuid: String, req: UpdateUserGroupReq): UserGroupResp {
        logger.info("更新用户组: uuid={}", uuid)

        val entity = requireUserGroup(uuid)
        sourceManagedGuard?.assertWritable(BridgeEntityType.GROUP, listOfNotNull(entity.id))

        // 2. 检查代码唯一性（如果修改了代码）
        if (!req.code.isNullOrBlank() && req.code != entity.code) {
            entity.tenantId?.let {
                val existing = getByCode(it, req.code!!)
                if (existing != null && existing.internalId != entity.id) {
                    throwError(ErrorCodeEnum.RESOURCE_ALREADY_EXISTS, "用户组代码已存在: ${req.code}")
                }
            }
            entity.code = req.code
        }

        // 3. 更新字段
        req.name?.let { entity.name = it }
        req.description?.let { entity.description = it }
        req.type?.let { entity.type = it }
        req.status?.let { entity.status = it }

        // 4. 保存
        entity.updatedAt = java.time.LocalDateTime.now()
        userGroupRepository.updateGroup(entity)

        logger.info("用户组更新成功: uuid={}", uuid)
        return toResp(entity)
    }

    @Transactional
    override fun deleteByUuid(uuid: String): Boolean {
        logger.info("删除用户组: uuid={}", uuid)

        val entity = requireUserGroup(uuid)
        val internalId = entity.id
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "用户组内部ID缺失: $uuid")
        sourceManagedGuard?.assertWritable(BridgeEntityType.GROUP, listOf(internalId))

        // 软删除
        entity.deletedAt = java.time.LocalDateTime.now()
        entity.updatedAt = entity.deletedAt
        userGroupRepository.updateGroup(entity)

        // 删除用户组成员关系
        userGroupMemberRepository.deleteMembersByGroupId(internalId)

        logger.info("用户组删除成功: uuid={}", uuid)
        return true
    }

    override fun getByUuid(uuid: String): UserGroupResp? {
        val entity = resolveUserGroup(uuid) ?: return null
        return toResp(entity)
    }

    override fun getByCode(tenantId: Long, code: String): UserGroupResp? {
        val entity = userGroupRepository.findGroupByCode(tenantId, code) ?: return null

        return toResp(entity)
    }

    // ========== 分页查询实现 ==========

    /**
     * 用户组列表（统一查询标准入口）。
     *
     * 空间作用域经 legacy `space_id` 参数解析（缺省回退会话空间），作为基线谓词在仓储层
     * 强制追加；[extraCondition] 是 UserGroupRsqlFilterAdapter 编译产物（filter/q）。
     * 排序经 [SortField] 白名单映射传入，分页由 pageSelect 收口。
     */
    fun listPageByFilter(
        tenantId: Long,
        spaceId: String?,
        extraCondition: Condition?,
        orderBy: Collection<SortField<*>>,
        pageNum: Long,
        pageSize: Long
    ): PageResult<UserGroupResp> {
        logger.debug("分页查询用户组: tenantId={}, spaceId={}", tenantId, spaceId)

        val effectiveSpaceId = resolveOptionalSpaceInternalId(spaceId) ?: RequestContext.getSpaceId()
        val page = userGroupRepository.pageGroupsByFilter(
            tenantId = tenantId,
            spaceId = effectiveSpaceId,
            extraCondition = extraCondition,
            orderBy = orderBy,
            pageNum = pageNum,
            pageSize = pageSize
        )
        return PageResult.of(
            page.data.map(::toResp),
            page.pagination.total,
            page.pagination.page,
            page.pagination.size
        )
    }

    // ========== 成员管理实现 ==========

    @Transactional
    override fun addUsers(groupId: String, userIds: List<String>): Int {
        logger.info("添加用户到用户组: groupId={}, userCount={}", groupId, userIds.size)

        val group = requireUserGroup(groupId)
        val internalGroupId = group.id
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "用户组内部ID缺失: $groupId")
        sourceManagedGuard?.assertWritable(BridgeEntityType.GROUP, listOf(internalGroupId))

        // 2. 添加成员
        var addedCount = 0
        val now = java.time.LocalDateTime.now()

        userIds.forEach { userIdentifier ->
            val membershipId = resolveMembershipInternalId(userIdentifier)
                ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的用户ID: $userIdentifier")
            // 检查是否已存在
            val existing = userGroupMemberRepository.findMember(internalGroupId, membershipId)

            if (existing == null) {
                val member = UserGroupMemberEntity().apply {
                    tenantId = group.tenantId
                    userGroupId = internalGroupId
                    userId = membershipId
                    isLeader = false
                    joinedAt = now.atZone(java.time.ZoneId.systemDefault()).toOffsetDateTime()
                }
                userGroupMemberRepository.insertMember(member)
                addedCount++
            }
        }

        logger.info("添加用户组成员完成: groupId={}, addedCount={}", groupId, addedCount)
        return addedCount
    }

    @Transactional
    override fun removeUsers(groupId: String, userIds: List<String>): Int {
        logger.info("从用户组移除用户: groupId={}, userCount={}", groupId, userIds.size)

        val internalGroupId = requireUserGroup(groupId).id
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "用户组内部ID缺失: $groupId")
        sourceManagedGuard?.assertWritable(BridgeEntityType.GROUP, listOf(internalGroupId))
        var removedCount = 0
        userIds.forEach { userIdentifier ->
            val membershipId = resolveMembershipInternalId(userIdentifier)
                ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的用户ID: $userIdentifier")
            val count = userGroupMemberRepository.deleteMember(internalGroupId, membershipId)
            removedCount += count
        }

        logger.info("移除用户组成员完成: groupId={}, removedCount={}", groupId, removedCount)
        return removedCount
    }

    override fun listMembersByUuid(uuid: String): List<UserGroupMemberResp> {
        logger.debug("查询用户组成员: groupId={}", uuid)

        val internalGroupId = requireUserGroup(uuid).id
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "用户组内部ID缺失: $uuid")
        return userGroupMemberRepository.listMembersWithUserInfo(internalGroupId)
    }

    // ========== 角色管理实现 ==========

    @Transactional
    override fun assignRole(groupId: String, roleId: String, createdBy: Long?): Boolean {
        val group = requireUserGroup(groupId)
        val internalGroupId = group.id
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "用户组内部ID缺失: $groupId")
        val internalRoleId = resolveRoleInternalId(roleId)
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "角色不存在: $roleId")

        // Check if already assigned (idempotent)
        val existing = subjectRoleRepository.findGroupRoleRelations(internalGroupId)
            .firstOrNull { it.roleId == internalRoleId }
        if (existing != null) return true

        val subjectRole = SubjectRoleEntity(
            tenantId = group.tenantId,
            subjectType = SubjectTypeEnum.GROUP,
            subjectId = internalGroupId,
            roleId = internalRoleId,
            sourceType = RoleSourceEnum.DIRECT,
            spaceId = group.spaceId,
            createdAt = OffsetDateTime.now(),
            updatedAt = OffsetDateTime.now(),
            createdBy = createdBy
        )
        subjectRoleRepository.insert(subjectRole)
        return true
    }

    @Transactional
    override fun removeRole(groupId: String, roleId: String): Boolean {
        val internalGroupId = requireUserGroup(groupId).id
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "用户组内部ID缺失: $groupId")
        val internalRoleId = resolveRoleInternalId(roleId)
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "角色不存在: $roleId")
        subjectRoleRepository.deleteBySubjectRole(SubjectTypeEnum.GROUP, internalGroupId, internalRoleId)
        return true
    }

    override fun getGroupRoles(groupId: String): List<GroupRoleItemResp> {
        val internalGroupId = requireUserGroup(groupId).id
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "用户组内部ID缺失: $groupId")
        val roles = subjectRoleRepository.findGroupRoleRelations(internalGroupId)
        return roles.map { relation ->
            GroupRoleItemResp(
                roleId = relation.roleId?.let { roleRepository.findById(it)?.takeIf { role -> role.deletedAt == null }?.uuid },
                spaceId = relation.spaceId?.let { spaceService.getById(it)?.id }
            )
        }
    }

    // ========== 统计查询实现 ==========

    override fun getStats(tenantId: Long, spaceId: String?): Map<String, Any?> {
        logger.debug("获取用户组统计: tenantId={}, spaceId={}", tenantId, spaceId)

        val effectiveSpaceId = resolveOptionalSpaceInternalId(spaceId) ?: RequestContext.getSpaceId()
        val totalGroups = userGroupRepository.countGroups(tenantId, effectiveSpaceId)
        val activeGroups = userGroupRepository.countGroups(tenantId, effectiveSpaceId, status = 1)

        return mapOf(
            "total" to totalGroups,
            "active" to activeGroups,
            "disabled" to (totalGroups - activeGroups),
            "tenantId" to tenantBaseService.getById(tenantId)?.id,
            "spaceId" to effectiveSpaceId?.let { spaceService.getById(it)?.id }
        )
    }

    // ========== 私有辅助方法 ==========

    private fun toResp(entity: UserGroupEntity): UserGroupResp {
        val tenantUuid = entity.tenantId?.let { tenantBaseService.getById(it)?.id }

        return UserGroupResp(
            id = entity.uuid ?: throw IllegalStateException("用户组UUID为空: ${entity.id ?: "unknown"}"),
            internalId = entity.id,
            tenantId = tenantUuid,
            internalTenantId = entity.tenantId,
            code = entity.code,
            name = entity.name,
            description = entity.description,
            type = entity.type,
            memberCount = 0,
            roleCount = 0,
            createdAt = entity.createdAt
        )
    }

    private fun requireUserGroup(identifier: String): UserGroupEntity {
        return resolveUserGroup(identifier)
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "用户组不存在: $identifier")
    }

    private fun resolveUserGroup(identifier: String): UserGroupEntity? {
        if (identifier.isBlank()) {
            return null
        }

        val byUuid = userGroupRepository.findGroupByUuid(identifier)
        if (byUuid != null) {
            return byUuid
        }

        val internalId = identifier.toLongOrNull() ?: return null
        val byId = userGroupRepository.findGroupById(internalId)
        return byId?.takeIf { it.deletedAt == null }
    }

    private fun resolveOptionalSpaceInternalId(spaceId: String?): Long? {
        if (spaceId.isNullOrBlank()) {
            return null
        }

        return spaceService.getByUuid(spaceId)?.internalId
            ?: spaceId.toLongOrNull()?.let { spaceService.getById(it)?.internalId }
            ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的空间ID: $spaceId")
    }

    private fun resolveMembershipInternalId(userId: String): Long? {
        if (userId.isBlank()) {
            return null
        }

        val membershipByUuid = membershipBaseService.getByUuid(userId)
        if (membershipByUuid != null) {
            return membershipByUuid.internalId
        }

        return userId.toLongOrNull()?.let { membershipBaseService.getById(it)?.internalId ?: it }
    }

    private fun resolveRoleEntity(roleId: String): RoleEntity? {
        if (roleId.isBlank()) {
            return null
        }

        val byUuid = roleRepository.findByUuid(roleId)
        if (byUuid != null) {
            return byUuid
        }

        val internalId = roleId.toLongOrNull() ?: return null
        val byId = roleRepository.findById(internalId)
        return byId?.takeIf { it.deletedAt == null }
    }

    private fun resolveRoleInternalId(roleId: String): Long? {
        return resolveRoleEntity(roleId)?.id
    }
}
