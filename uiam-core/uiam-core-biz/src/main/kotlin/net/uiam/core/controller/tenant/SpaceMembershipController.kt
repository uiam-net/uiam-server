package net.uiam.core.controller.tenant

import net.uiam.core.domain.resp.BatchResultResp
import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.http.HttpStatus
import org.springframework.web.bind.annotation.*
import net.uiam.authn.service.ICredentialBaseService
import net.uiam.authz.annotation.RequiresDataPermission
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.core.domain.enums.bridge.BridgeEntityType
import net.uiam.core.bridge.ISourceManagedGuard
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.convert.toUserResp
import net.uiam.core.domain.enums.ErrorCodeEnum
import tech.zhenbei.unilibs.rest.pagination.PageResult
import net.uiam.core.exception.throwError
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.repository.SpaceRepository
import net.uiam.core.repository.TenantRepository
import net.uiam.core.search.MembershipAttributeRsqlSpecs
import net.uiam.core.search.MembershipRsqlFilterAdapter
import net.uiam.core.service.authz.IUserRoleQueryService
import net.uiam.core.service.attribute.IMembershipAttributeValuesService
import net.uiam.core.service.org.IOrgMembershipLookup
import tech.zhenbei.unilibs.jooq.extension.PageRequests

/**
 * 空间管理员 - 成员管理 Controller
 *
 * V2.0 更新：使用单层 Membership 模型
 *
 * 提供空间级别的用户管理API：
 * - 成员 CRUD 操作
 * - 成员状态管理
 * - 角色分配
 * - 空间级数据隔离
 *
 * 路径前缀：/admv1/spaces/{spaceId}/users
 *
 * @author UIAM Team
 * @since 2026-02-26
 */
@Tag(name = "👥 空间成员管理", description = "空间管理员进行成员 CRUD、状态管理、角色分配")
@RestController
@RequestMapping("/admv1/spaces/{spaceId}/users")
class SpaceMembershipController(
    private val membershipRepository: MembershipRepository,
    private val spaceRepository: SpaceRepository,
    private val tenantRepository: TenantRepository,
    private val membershipBaseService: net.uiam.core.service.identity.IMembershipBaseService,
    private val membershipInternalService: net.uiam.core.service.identity.IMembershipInternalService,
    private val credentialBaseService: ICredentialBaseService,
    private val userRoleAssignmentService: net.uiam.core.service.authz.IUserRoleAssignmentService,
    private val userRoleQueryService: IUserRoleQueryService,
    private val fieldValuesService: IMembershipAttributeValuesService,
    private val membershipAttributeRsqlSpecs: MembershipAttributeRsqlSpecs,
    private val orgMembershipLookup: IOrgMembershipLookup,
    // legacy ERP sidecar bridge：源端托管成员对管理面写只读；可空以便裁剪部署与单测构造
    private val sourceManagedGuard: ISourceManagedGuard? = null
) {

    private val logger = org.slf4j.LoggerFactory.getLogger(SpaceMembershipController::class.java)

    /** 当前操作者的内部角色 id 集合（扩展属性写门禁用）。 */
    private fun currentUserRoleIds(): List<Long> {
        // 当前用户身份缺失 → 401 authentication_failed（与 BaseController.getCurrentAdminId 同口径）
        val userId = RequestContext.getUserId()
            ?: throwError(ErrorCodeEnum.AUTHENTICATION_FAILED, "无法识别当前操作者")
        return userRoleQueryService.getUserRoles(userId).mapNotNull { it.internalId }
    }

    /**
     * 验证空间ID上下文
     */
    private fun requireSpace(pathSpaceId: String): net.uiam.core.domain.entity.SpaceEntity {
        return spaceRepository.findSpaceByUuid(pathSpaceId)
            ?: throw NoSuchElementException("空间不存在: $pathSpaceId")
    }

    private fun validateSpaceContext(pathSpaceId: String): net.uiam.core.domain.entity.SpaceEntity {
        val space = requireSpace(pathSpaceId)
        val contextSpaceId = RequestContext.getSpaceId()
            ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "空间上下文未设置，请提供 X-Space-Id Header")

        if (space.id != contextSpaceId) {
            // 刻意明确出 403：路径空间 id 与上下文空间 id 都是调用方自己提供的值，这里不查任何第三方
            // 资源，不构成存在性预言机——与成员/角色守卫的「伪装成查不到」不是同一类场景
            throwError(ErrorCodeEnum.ACCESS_DENIED, "URL中的空间ID与上下文不一致: pathSpaceId=$pathSpaceId, contextSpaceId=$contextSpaceId")
        }

        return space
    }

    private fun requireMembership(
        space: net.uiam.core.domain.entity.SpaceEntity,
        membershipUuid: String
    ): net.uiam.core.domain.entity.MembershipEntity {
        val membership = membershipRepository.findMembershipByUuid(membershipUuid)
            ?: throwError(ErrorCodeEnum.MEMBERSHIP_NOT_FOUND, "用户不存在: $membershipUuid")

        if (membership.spaceId != space.id) {
            throwError(ErrorCodeEnum.ACCESS_DENIED, "用户不属于该空间")
        }

        return membership
    }

    /**
     * 查询本空间用户（分页，统一查询标准）
     *
     * filter/sort 编译为 DB 侧谓词；selector 白名单按请求动态装配（MembershipAttributeRsqlSpecs.specsFor）：
     * 静态 9 selector + role_uuid + 本空间 filterable 扩展属性（语法规格 v1 全集，条件树等价）。
     * DB 分页后仅对当页数据做扩展属性富化（enrichListValues）——富化字段不进白名单。
     */
    @GetMapping
    @RequiresDataPermission(column = "internalId", deptColumn = "internalOrgUuids")
    @Operation(
        summary = "查询空间用户列表",
        description = "分页查询指定空间的用户。标准参数：q(关键词,命中 username/email/phone/display_name 的 " +
            "OR 大小写不敏感 contains)/filter(RSQL)/sort/page/size；" +
            "page_num/page_size/keyword 为兼容旧参数，与标准参数合并而非互斥。spaceId 为路径基线，不是 filter selector。" +
            "filter selector 白名单：静态 9 个（status/member_type/username/email/phone/display_name/" +
            "external_id/created_at/updated_at，固定字段算子已对齐条件树矩阵：username 族含 =in=/=out=、" +
            "时间含 ==/!=）+ role_uuid（==/​=in= 命中任一角色；!=/​=out= 否定=全无这些角色，均 EXISTS 语义，未知角色 400）+ " +
            "扩展属性（selector=属性uuid，语法规格 v1 全集：text/number/date/select/multiselect 按类型分派；" +
            "非 filterable/不存在/跨空间一律 400 Unknown filter selector）。" +
            "空语义：sel==null / sel!=null（JSON 空值 = NULL 或键缺失或 '' 或 '[]'，" +
            "字面 \"null\" 字符串亦计空，双方言一致，!=null 为精确补集）；" +
            "contains 语义：sel=in=(…) 任意命中（multiselect 为 contains-any，属性键缺失行不命中）、" +
            "sel=out=(…) 全不命中（属性键缺失行计「不包含」命中，双方言一致）、" +
            "contains_all 发射为重复单值 =in= 的 AND。" +
            "注意：引号 \"null\" 与 null 字面量在解析层不可区分（rsql-parser 2.1.0 不保留引号性），" +
            "sel==\"null\" 同样触发空语义；匹配字面字符串请用 sel==*null*。" +
            "默认排序 created_at desc, id desc（空间端点恒限 status=1 活跃成员）"
    )
    fun listUsers(
        @PathVariable spaceId: String,
        @RequestParam(required = false) q: String?,
        @RequestParam(required = false) filter: String?,
        @RequestParam(required = false) sort: String?,
        @RequestParam(required = false) page: Long?,
        @RequestParam(required = false) size: Long?,
        @RequestParam(name = "page_num", defaultValue = "1") pageNum: Long,
        @RequestParam(name = "page_size", defaultValue = "20") pageSize: Long,
        @RequestParam(required = false) keyword: String?
    ): PageResult<net.uiam.core.domain.resp.UserResp> {
        val space = validateSpaceContext(spaceId)
        val tenantUuid = space.tenantId?.let { tenantRepository.findTenantById(it)?.uuid }

        logger.debug("查询空间用户列表: spaceId={}, keyword={}", spaceId, q ?: keyword)

        // 动态 selector 白名单：静态 + role_uuid + 本空间 filterable 属性伪字段
        val specs = membershipAttributeRsqlSpecs.specsFor(
            space.tenantId ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "空间缺少租户上下文"),
            space.id,
            filter
        )
        val extra = listOfNotNull(
            MembershipRsqlFilterAdapter.parse(filter, specs),
            MembershipRsqlFilterAdapter.keyword(q ?: keyword)
        ).reduceOrNull { acc, next -> acc.and(next) }

        val resultPage = membershipRepository.pageMembershipsBySpaceFilter(
            spaceId = space.id ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的空间ID"),
            extraCondition = extra,
            orderBy = MembershipRsqlFilterAdapter.sort(sort),
            pageNum = PageRequests.clampPage(page ?: pageNum),
            pageSize = PageRequests.clampSize(size ?: pageSize)
        )
        // 空间级列表回填扩展属性值（仅 list_visible 字段；租户级列表不回填，规格 §6.4）
        val enrichedValues = fieldValuesService.enrichListValues(resultPage.data)
        // 回填组织维度（数据权限 DEPT/CUSTOM 行过滤；IOrgMembershipLookup 由 dept-biz 实现）
        val orgUuidsByMembership = orgMembershipLookup.findOrgUuidsByMemberships(
            resultPage.data.mapNotNull { it.id },
            space.id
        )
        val records = resultPage.data.map { membership ->
            toUserResp(membership, tenantUuid).apply {
                customFields = enrichedValues[membership.id]
                internalOrgUuids = orgUuidsByMembership[membership.id]
            }
        }
        logger.debug("查询到 {} 个用户", records.size)
        return PageResult.of(records, resultPage.pagination.total, resultPage.pagination.page, resultPage.pagination.size)
    }

    /**
     * 查询用户详情
     */
    @GetMapping("/{id}")
    @Operation(summary = "查询用户详情", description = "查询指定空间的用户详情")
    fun getUser(
        @PathVariable spaceId: String,
        @PathVariable("id") id: String
    ): net.uiam.core.domain.resp.UserResp {
        val space = validateSpaceContext(spaceId)
        val tenantUuid = space.tenantId?.let { tenantRepository.findTenantById(it)?.uuid }
        logger.debug("查询空间用户详情: spaceId={}, userId={}", spaceId, id)

        val membership = requireMembership(space, id)

        return toUserResp(membership, tenantUuid)
    }

    /**
     * 创建用户
     */
    @ResponseStatus(HttpStatus.CREATED)
    @PostMapping
    @RequiresPermission(value = ["tenant:user:create"])
    @Operation(summary = "创建用户", description = "在指定空间中创建用户")
    fun createUser(
        @PathVariable spaceId: String,
        @RequestBody request: net.uiam.core.domain.req.UserCreateReq
    ): net.uiam.core.domain.resp.UserResp {
        val space = validateSpaceContext(spaceId)
        val tenantUuid = space.tenantId?.let { tenantRepository.findTenantById(it)?.uuid }
        logger.info("在空间中创建用户: spaceId={}, username={}", spaceId, request.username)
        val spaceIdLong = space.id ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的空间ID")

        val existingMembership = membershipRepository.findMembershipByTenantSpaceAndUsername(
            space.tenantId!!,
            spaceIdLong,
            request.username
        )

        if (existingMembership?.status == 1) {
            logger.warn("用户已存在于该空间: username={}, spaceId={}", request.username, spaceId)
            throwError(ErrorCodeEnum.MEMBERSHIP_ALREADY_EXISTS, "用户已存在于该空间")
        }

        // 必填字段校验前置（controller ruling：防止建出无值孤儿用户）
        fieldValuesService.validateRequiredOnCreate(spaceIdLong, request.customFields ?: emptyMap())

        // 使用 createWithProfile 创建成员（直接在 membership 中包含用户信息）
        val membership = membershipInternalService.createWithProfile(
            tenantId = space.tenantId!!,
            spaceId = space.id!!,
            username = request.username,
            email = request.email,
            displayName = request.realName,
            memberType = "STANDARD"
        )

        // 创建密码凭证（基于 membershipId）
        credentialBaseService.createPasswordCredentialForMembership(
            membershipId = membership.id!!,
            tenantId = space.tenantId!!,
            identifier = request.username,
            password = request.password
        )

        // 写入扩展属性值（门禁按当前操作者角色）
        fieldValuesService.replaceFieldValues(
            tenantId = space.tenantId!!,
            spaceId = spaceIdLong,
            membershipId = membership.id!!,
            values = request.customFields ?: emptyMap(),
            roleIds = currentUserRoleIds()
        )

        logger.info("空间用户创建成功: membershipId={}, username={}", membership.id, membership.username)
        return toUserResp(membership, tenantUuid)
    }

    /**
     * 更新用户
     */
    @PutMapping("/{id}")
    @RequiresPermission(value = ["tenant:user:update"])
    @Operation(summary = "更新用户", description = "更新指定空间的用户信息")
    fun updateUser(
        @PathVariable spaceId: String,
        @PathVariable("id") id: String,
        @RequestBody request: net.uiam.core.domain.req.UserUpdateReq
    ): net.uiam.core.domain.resp.UserResp {
        val space = validateSpaceContext(spaceId)
        val tenantUuid = space.tenantId?.let { tenantRepository.findTenantById(it)?.uuid }
        logger.info("更新空间用户: spaceId={}, membershipId={}", spaceId, id)

        val membership = requireMembership(space, id)

        // legacy ERP sidecar bridge：源端托管成员只读（同步管线自身经 BridgeSyncContext 放行）
        sourceManagedGuard?.assertWritable(BridgeEntityType.USER, listOfNotNull(membership.id))

        // 更新 membership 信息
        request.realName?.let { membership.displayName = it }
        request.email?.let { membership.email = it }
        request.phone?.let { membership.phone = it }
        membership.updatedAt = java.time.OffsetDateTime.now()

        membershipRepository.updateMembership(membership)

        // 扩展属性值：仅当请求显式携带 custom_fields 时替换（null = 不改）
        request.customFields?.let { customFields ->
            fieldValuesService.replaceFieldValues(
                tenantId = membership.tenantId ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "用户缺少租户上下文"),
                spaceId = membership.spaceId ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "用户缺少空间上下文"),
                membershipId = membership.id ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的用户ID"),
                values = customFields,
                roleIds = currentUserRoleIds()
            )
        }

        logger.info("空间用户更新成功: membershipId={}", id)
        return toUserResp(membership, tenantUuid)
    }

    /**
     * 删除用户
     */
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @DeleteMapping("/{id}")
    @RequiresPermission(value = ["tenant:user:delete"])
    @Operation(summary = "删除用户", description = "从指定空间中删除用户（软删除成员关系）")
    fun deleteUser(
        @PathVariable spaceId: String,
        @PathVariable("id") id: String
    ) {
        val space = validateSpaceContext(spaceId)
        logger.info("删除空间用户: spaceId={}, membershipId={}", spaceId, id)

        val membership = requireMembership(space, id)

        membership.status = 0
        membershipRepository.updateMembership(membership)

        logger.info("空间用户已删除: membershipId={}", id)
    }

    /**
     * 暂停用户
     */
    @PostMapping("/{id}/suspend")
    @RequiresPermission(value = ["tenant:user:update"])
    @Operation(summary = "暂停用户", description = "暂停指定空间的用户")
    fun suspendUser(
        @PathVariable spaceId: String,
        @PathVariable("id") id: String
    ) {
        val space = validateSpaceContext(spaceId)
        val membership = requireMembership(space, id)

        membership.status = 0
        membershipRepository.updateMembership(membership)

        logger.info("空间用户已暂停: membershipId={}", id)
    }

    /**
     * 激活用户
     */
    @PostMapping("/{id}/activate")
    @RequiresPermission(value = ["tenant:user:update"])
    @Operation(summary = "激活用户", description = "激活指定空间的用户")
    fun activateUser(
        @PathVariable spaceId: String,
        @PathVariable("id") id: String
    ) {
        val space = validateSpaceContext(spaceId)
        val membership = requireMembership(space, id)

        membership.status = 1
        membershipRepository.updateMembership(membership)

        logger.info("空间用户已激活: membershipId={}", id)
    }

    /**
     * 重置用户密码
     */
    @PostMapping("/{id}/reset-password")
    @RequiresPermission(value = ["tenant:user:reset_password"])
    @Operation(summary = "重置用户密码", description = "重置指定空间用户的密码")
    fun resetPassword(
        @PathVariable spaceId: String,
        @PathVariable("id") id: String,
        @RequestBody request: Map<String, Any>
    ) {
        val space = validateSpaceContext(spaceId)
        logger.info("重置空间用户密码: spaceId={}, membershipId={}", spaceId, id)

        val membership = requireMembership(space, id)

        @Suppress("UNCHECKED_CAST")
        val newPassword = (request["newPassword"] as? String)
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "新密码不能为空")

        if (newPassword.length < 6 || newPassword.length > 100) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "密码长度必须在6-100字符之间")
        }

        // 查询用户的密码凭证（通过 membershipId）
        val credential = credentialBaseService.getByMembershipId(membership.id!!, "PASSWORD")
            ?: throw NoSuchElementException("未找到用户的密码凭证")

        credentialBaseService.updatePassword(credential.id.toString(), newPassword)

        logger.info("空间用户密码重置成功: membershipId={}, credentialId={}", id, credential.id)
    }

    /**
     * 批量删除用户（REST 标准 R3 §1.1 batch-delete 形态）
     */
    @PostMapping("/batch-delete")
    @RequiresPermission(value = ["tenant:user:delete"])
    @Operation(summary = "批量删除用户", description = "批量删除指定空间的用户；body {\"uuids\": [...]}")
    fun batchDeleteUsers(
        @PathVariable spaceId: String,
        @RequestBody request: Map<String, Any>
    ): BatchResultResp {
        val space = validateSpaceContext(spaceId)
        @Suppress("UNCHECKED_CAST")
        val userIds = ((request["uuids"] ?: request["ids"]) as? List<String>)
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "uuids 列表不能为空")

        logger.info("批量删除空间用户: spaceId={}, count={}", spaceId, userIds.size)

        val succeeded = mutableListOf<Any>()
        val failed = mutableListOf<BatchResultResp.Failure>()
        userIds.forEachIndexed { index, userId ->
            try {
                val membership = membershipRepository.findMembershipByUuid(userId)
                if (membership != null && membership.spaceId == space.id) {
                    membership.status = 0
                    membershipRepository.updateMembership(membership)
                    logger.debug("空间用户已删除: membershipId={}", userId)
                    succeeded.add(userId)
                } else {
                    failed.add(BatchResultResp.Failure(index, ErrorCodeEnum.MEMBERSHIP_NOT_FOUND.code, "用户不存在或不属于该空间: $userId"))
                }
            } catch (e: Exception) {
                logger.warn("删除用户失败: membershipId={}, error={}", userId, e.message)
                failed.add(BatchResultResp.Failure(index, ErrorCodeEnum.SYSTEM_ERROR.code, "删除失败: ${e.message}"))
            }
        }

        logger.info("批量删除完成: spaceId={}, 成功数={}", spaceId, succeeded.size)
        return BatchResultResp(succeeded, failed)
    }

    /**
     * 旧形态（弃用窗口）：POST /admv1/spaces/{spaceId}/users/batch/delete 将在一个发布周期后移除（R3 §1.1 batch-delete）
     */
    @Deprecated("改用 POST .../users/batch-delete，本路径将在一个发布周期后移除")
    @PostMapping("/batch/delete")
    @RequiresPermission(value = ["tenant:user:delete"])
    @Operation(summary = "批量删除用户（旧路径，已弃用）")
    fun batchDeleteUsersLegacy(
        @PathVariable spaceId: String,
        @RequestBody request: Map<String, Any>
    ): BatchResultResp {
        return batchDeleteUsers(spaceId, request)
    }

    /**
     * 分配角色
     */
    @PutMapping("/{id}/roles")
    @RequiresPermission(value = ["tenant:role:assign"])
    @Operation(summary = "分配角色", description = "为指定空间的用户分配角色")
    fun assignRoles(
        @PathVariable spaceId: String,
        @PathVariable("id") id: String,
        @RequestBody request: Map<String, Any>
    ) {
        val space = validateSpaceContext(spaceId)
        @Suppress("UNCHECKED_CAST")
        val roleIds = (request["roleIds"] as? List<String>) ?: emptyList()

        val membership = requireMembership(space, id)
        val spaceIdLong = space.id ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的空间ID")
        val createdBy = RequestContext.getUserId() ?: membership.id
            ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的操作者ID")

        roleIds.forEach { roleUuid ->
            userRoleAssignmentService.assignRoleToUserByUuid(
                userId = membership.id ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的用户ID"),
                roleUuid = roleUuid,
                createdBy = createdBy,
                spaceId = spaceIdLong
            )
        }

        logger.info("角色分配成功: membershipId={}, roleCount={}", id, roleIds.size)
    }

    /**
     * 获取用户统计
     */
    @GetMapping("/stats")
    @Operation(summary = "获取用户统计", description = "获取指定空间的用户统计信息")
    fun getUserStats(@PathVariable spaceId: String): Map<String, Any> {
        val space = validateSpaceContext(spaceId)
        logger.debug("获取空间用户统计: spaceId={}", spaceId)

        val internalSpaceId = space.id ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的空间ID")
        val totalMembers = membershipRepository.countMembershipsBySpace(internalSpaceId)
        val activeMembers = membershipRepository.countMembershipsBySpace(internalSpaceId, 1)

        return mapOf(
            "total" to totalMembers,
            "active" to activeMembers,
            "suspended" to (totalMembers - activeMembers),
            "spaceId" to spaceId
        )
    }
}
