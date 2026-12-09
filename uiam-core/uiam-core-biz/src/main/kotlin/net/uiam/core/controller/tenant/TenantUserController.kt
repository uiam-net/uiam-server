package net.uiam.core.controller.tenant

import tech.zhenbei.unilibs.rest.pagination.toPageAll
import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import jakarta.validation.Valid
import org.slf4j.LoggerFactory
import org.springframework.http.HttpStatus
import org.springframework.web.bind.annotation.*
import net.uiam.authn.service.ICredentialBaseService
import net.uiam.audit.annotation.Audited
import net.uiam.audit.domain.enums.AuditActionEnum
import net.uiam.audit.domain.enums.AuditTypeEnum
import net.uiam.audit.domain.enums.RiskLevelEnum
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.core.domain.enums.bridge.BridgeEntityType
import net.uiam.core.bridge.ISourceManagedGuard
import net.uiam.core.service.authz.IUserRoleQueryService
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.convert.toUserDetailResp
import net.uiam.core.domain.convert.toUserResp
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.req.ResetPasswordReq
import net.uiam.core.domain.req.ReplaceFieldValuesReq
import net.uiam.core.domain.req.TenantUserUpdateReq
import net.uiam.core.domain.req.UserBatchImportListReq
import net.uiam.core.domain.resp.MemberTagSuggestionResp
import net.uiam.core.domain.resp.UserBatchImportResp
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.jooq.extension.PageRequests
import tech.zhenbei.unilibs.jooq.rsql.RsqlFilters
import net.uiam.core.search.MembershipAttributeRsqlSpecs
import net.uiam.core.search.MembershipRsqlFilterAdapter
import net.uiam.metadata.attribute.domain.resp.AttributeValueResp
import net.uiam.core.domain.resp.RoleBriefResp
import net.uiam.core.domain.resp.OffboardingChecklistResp
import net.uiam.core.domain.resp.UserDetailResp
import net.uiam.core.domain.resp.UserResp
import net.uiam.core.domain.resp.UserStatsResp
import net.uiam.core.exception.throwError
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.repository.SpaceRepository
import net.uiam.core.repository.TenantRepository
import tech.zhenbei.unilibs.common.util.encrypt.PasswordUtils
import net.uiam.core.service.impl.OffboardingChecklistService
import net.uiam.core.service.identity.IMembershipBaseService
import net.uiam.core.service.identity.IMembershipInternalService
import net.uiam.core.service.identity.impl.UserBatchImportService
import net.uiam.core.service.attribute.IMembershipAttributeValuesService
import net.uiam.core.service.attribute.MemberTagSuggestionService

/**
 * 租户级用户管理 Controller
 *
 * 供租户管理员跨空间查看/管理所有用户。
 *
 * 权限口径：/admv1 前缀的过滤链规则同时放行 space_admin（管理自己空间的资源），本控制器
 * 是「租户管理员跨空间」口径，全部接口都带权限码门禁——读接口 `tenant:user:list`，
 * 空间侧的成员读写在 `/admv1/spaces/{spaceId}/users`（R12a，守卫见
 * TenantUserControllerReadEndpointsGuardTest）。
 *
 * @author UIAM Team
 */
@Tag(name = "👤 租户用户管理", description = "租户管理员跨空间管理所有用户")
@RestController
@RequestMapping("/admv1/users")
class TenantUserController(
    private val membershipRepository: MembershipRepository,
    private val membershipBaseService: IMembershipBaseService,
    private val membershipInternalService: IMembershipInternalService,
    private val userBatchImportService: UserBatchImportService,
    private val tenantRepository: TenantRepository,
    private val spaceRepository: SpaceRepository,
    private val credentialBaseService: ICredentialBaseService,
    private val oneTimePasswordService: net.uiam.authn.service.IOneTimePasswordService,
    private val userRoleQueryService: IUserRoleQueryService,
    private val fieldValuesService: IMembershipAttributeValuesService,
    private val memberTagSuggestionService: MemberTagSuggestionService,
    private val offboardingChecklistService: OffboardingChecklistService,
    private val membershipAttributeRsqlSpecs: MembershipAttributeRsqlSpecs,
    // legacy ERP sidecar bridge：源端托管成员对管理面写只读；可空以便裁剪部署与单测构造
    private val sourceManagedGuard: ISourceManagedGuard? = null
) {
    private val logger = LoggerFactory.getLogger(javaClass)

    private fun requireTenantMembership(uuid: String, tenantId: Long): MembershipEntity {
        val membership = membershipRepository.findMembershipByUuid(uuid)
            ?: throwError(ErrorCodeEnum.MEMBERSHIP_NOT_FOUND, "用户不存在")

        if (membership.tenantId != tenantId) {
            throwError(ErrorCodeEnum.ACCESS_DENIED, "无权操作该用户")
        }

        return membership
    }

    /** 当前操作者的内部角色 id 集合（角色门禁用）。 */
    private fun currentUserRoleIds(): List<Long> {
        val userId = RequestContext.getUserId()
            ?: throwError(ErrorCodeEnum.ACCESS_DENIED, "无法识别当前操作者")
        return userRoleQueryService.getUserRoles(userId).mapNotNull { it.internalId }
    }

    @GetMapping
    @RequiresPermission(value = ["tenant:user:list"])
    @Operation(
        summary = "用户列表",
        description = "分页查询租户下所有用户。标准参数：q(关键词,命中 username/display_name 的 " +
            "OR 大小写不敏感 contains；等保 P2 起 email/phone 已密文化，退出 q 命中面)/" +
            "filter(RSQL)/sort/page/size；" +
            "keyword/status/memberType/pageNum/pageSize 为兼容旧参数，与标准参数合并而非互斥。" +
            "filter selector 白名单：静态 9 个（status/member_type/username/email/phone/display_name/" +
            "external_id/created_at/updated_at）。其中 email/phone 等保 P2 起密文化，仅精确等值：" +
            "==/!=/=in=/=out= 按盲索引（HMAC）编译，*v* 模糊一律 400；" +
            "username/display_name 全封闭集 {EQ,NEQ,IN,OUT} + `*v*` contains；" +
            "时间含 ==/!=。" +
            "role_uuid（==/​=in= 命中任一角色；!=/​=out= 否定=全无这些角色，均 EXISTS 语义，未知角色 400）+ " +
            "扩展属性（selector=属性uuid，语法规格 v1 全集：text/number/date/select/multiselect 按类型分派；" +
            "需要 X-Space-Id 提供空间上下文，非 filterable/不存在/跨空间一律 400 Unknown filter selector）。" +
            "空语义：sel==null / sel!=null（JSON 空值 = NULL 或键缺失或 '' 或 '[]'，" +
            "字面 \"null\" 字符串亦计空，双方言一致，!=null 为精确补集）；" +
            "contains 语义：sel=in=(…) 任意命中（multiselect 为 contains-any，属性键缺失行不命中）、" +
            "sel=out=(…) 全不命中（属性键缺失行计「不包含」命中，双方言一致）、" +
            "contains_all 发射为重复单值 =in= 的 AND。" +
            "注意：引号 \"null\" 与 null 字面量在解析层不可区分（rsql-parser 2.1.0 不保留引号性），" +
            "sel==\"null\" 同样触发空语义；匹配字面字符串请用 sel==*null*。" +
            "默认排序 created_at desc, id desc"
    )
    fun listUsers(
        @RequestParam(required = false) q: String?,
        @RequestParam(required = false) filter: String?,
        @RequestParam(required = false) sort: String?,
        @RequestParam(required = false) page: Long?,
        @RequestParam(required = false) size: Long?,
        @RequestParam(required = false) pageNum: Long?,
        @RequestParam(required = false) pageSize: Long?,
        @RequestParam(required = false) keyword: String?,
        @RequestParam(required = false) status: Int?,
        @RequestParam(required = false) memberType: String?
    ): PageResult<UserResp> {
        val tenantId = RequestContext.requireTenantId()
        val tenantUuid = tenantRepository.findTenantById(tenantId)?.uuid

        // legacy 单值参数并入标准 filter（合并不拒绝）
        val effectiveFilter = RsqlFilters.merge(
            filter,
            listOf(
                status?.let { "status==$it" },
                memberType?.takeIf { it.isNotBlank() }?.let { "member_type==$it" }
            )
        )
        // 动态 selector 白名单：静态 + role_uuid + 空间 filterable 属性（空间上下文缺失时仅前两者）
        val specs = membershipAttributeRsqlSpecs.specsFor(tenantId, RequestContext.getSpaceId(), effectiveFilter)
        val extra = listOfNotNull(
            MembershipRsqlFilterAdapter.parse(effectiveFilter, specs),
            MembershipRsqlFilterAdapter.keyword(q ?: keyword)
        ).reduceOrNull { acc, next -> acc.and(next) }

        val pageResult = membershipRepository.pageMembershipsByTenantFilter(
            tenantId = tenantId,
            extraCondition = extra,
            orderBy = MembershipRsqlFilterAdapter.sort(sort),
            pageNum = PageRequests.clampPage(page ?: pageNum),
            pageSize = PageRequests.clampSize(size ?: pageSize)
        )
        return PageResult.of(
            pageResult.data.map { toUserResp(it, tenantUuid) },
            pageResult.pagination.total,
            pageResult.pagination.page,
            pageResult.pagination.size
        )
    }

    @GetMapping("/{id}")
    @RequiresPermission(value = ["tenant:user:list"])
    @Operation(summary = "用户详情", description = "查询用户详情，含角色、空间、凭证状态")
    fun getUserDetail(@PathVariable id: String): UserDetailResp {
        val tenantId = RequestContext.requireTenantId()
        val tenantUuid = tenantRepository.findTenantById(tenantId)?.uuid
        val membership = requireTenantMembership(id, tenantId)

        val space = membership.spaceId?.let(spaceRepository::findSpaceById)
        val spaceName = space?.name
        val spaceUuid = space?.uuid

        val roles = userRoleQueryService.getUserRoles(membership.id!!)
        val hasPassword = credentialBaseService.getByMembershipId(membership.id!!, "PASSWORD") != null

        return toUserDetailResp(
            membership = membership,
            tenantUuid = tenantUuid,
            spaceUuid = spaceUuid,
            spaceName = spaceName,
            roles = roles,
            hasPassword = hasPassword
        )
    }

    @GetMapping("/by-external-id")
    @RequiresPermission(value = ["tenant:user:list"])
    @Operation(
        summary = "按外部标识查用户",
        description = "外部系统主键（如业务应用 staffId）→ uiam membership 的运行期反查通道；" +
            "响应中的 external_id 字段即传入值，供双向对照"
    )
    @Deprecated("读碎片；改用 GET /admv1/users?filter=external_id==<value>（adapter 已支持）。一个发布周期后移除")
    fun getUserByExternalId(@RequestParam externalId: String): UserDetailResp {
        if (externalId.isBlank()) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "externalId 不能为空")
        }
        val tenantId = RequestContext.requireTenantId()
        val membership = membershipInternalService.getByExternalId(tenantId, externalId)
            ?: throwError(ErrorCodeEnum.MEMBERSHIP_NOT_FOUND, "external_id=$externalId 对应的用户不存在")

        return getUserDetail(membership.uuid ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "用户数据异常：uuid 缺失"))
    }

    @GetMapping("/by-phone")
    @RequiresPermission(value = ["tenant:user:list"])
    @Operation(
        summary = "按手机号查用户",
        description = "租户内手机号精确反查（E.164 规范形入参由调用方归一；服务端归一后 HMAC 盲索引等值，" +
            "等保 P2 起手机号列密文化、明文列禁止 WHERE）。供外部系统身份同步的" +
            "权威侧先查复用：命中即沿用既有账号（external_id/uuid 不换），只更新数据——避免" +
            "投影侧换库重建后另建新号造成权威侧双账号（等保 P2 配套读通道）"
    )
    fun getUserByPhone(@RequestParam phone: String): UserDetailResp {
        if (phone.isBlank()) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "phone 不能为空")
        }
        val tenantId = RequestContext.requireTenantId()
        val membership = membershipRepository.findMembershipByTenantAndPhone(tenantId, phone)
            ?: throwError(ErrorCodeEnum.MEMBERSHIP_NOT_FOUND, "phone=$phone 对应的用户不存在")

        return getUserDetail(membership.uuid ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "用户数据异常：uuid 缺失"))
    }

    @PostMapping("/batch")
    @RequiresPermission(value = ["tenant:user:create"])
    @Operation(
        summary = "存量用户批量导入（迁移期专用）",
        description = "把外部系统存量账号批量落成 membership。幂等键=external_id（重放返回 EXISTED）；" +
            "单条失败不影响其余条目，逐条返回结果；配额不足在开始前整体拒绝。" +
            "落位空间：优先当前空间上下文（X-Space-Id），否则租户默认空间 default"
    )
    fun batchImportUsers(@RequestBody req: UserBatchImportListReq): UserBatchImportResp {
        val tenantId = RequestContext.requireTenantId()
        val spaceId = RequestContext.getSpaceId()
            ?: spaceRepository.findSpaceByCode(tenantId, "default")?.id
            ?: throwError(ErrorCodeEnum.SPACE_NOT_FOUND, "租户默认空间不存在，请提供 X-Space-Id 或先创建默认空间")

        return userBatchImportService.batchImport(tenantId, spaceId, req.users)
    }

    /**
     * 旧形态（弃用窗口）：POST /admv1/users/batch-import 将在一个发布周期后移除（R3 §1.1：导入归 batch）
     */
    @Deprecated("改用 POST /admv1/users/batch，本路径将在一个发布周期后移除")
    @PostMapping("/batch-import")
    @RequiresPermission(value = ["tenant:user:create"])
    fun batchImportUsersLegacy(@RequestBody req: UserBatchImportListReq): UserBatchImportResp {
        return batchImportUsers(req)
    }

    @PutMapping("/{id}")
    @RequiresPermission(value = ["tenant:user:update"])
    @Operation(summary = "更新用户", description = "更新用户基本信息")
    fun updateUser(
        @PathVariable id: String,
        @RequestBody req: TenantUserUpdateReq
    ): UserDetailResp {
        val tenantId = RequestContext.requireTenantId()
        val membership = requireTenantMembership(id, tenantId)

        // legacy ERP sidecar bridge：源端托管成员只读（同步管线自身经 BridgeSyncContext 放行）
        sourceManagedGuard?.assertWritable(BridgeEntityType.USER, listOfNotNull(membership.id))

        // 更新字段
        req.displayName?.let { membership.displayName = it }
        req.email?.let { membership.email = it }
        req.phone?.let { membership.phone = it }
        req.memberType?.let { membership.memberType = it }
        req.status?.let { membership.status = it }

        membershipRepository.updateMembership(membership)

        logger.info("租户用户更新: membershipId={}, fields={}", id, req)
        return getUserDetail(id)
    }

    @ResponseStatus(HttpStatus.NO_CONTENT)
    @DeleteMapping("/{id}")
    @RequiresPermission(value = ["tenant:user:delete"])
    @Operation(summary = "删除用户", description = "软删除用户")
    fun deleteUser(@PathVariable id: String) {
        val tenantId = RequestContext.requireTenantId()
        val membership = requireTenantMembership(id, tenantId)
        membershipBaseService.delete(membership.id ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的用户ID"))
        logger.info("租户用户删除: membershipUuid={}, membershipId={}", id, membership.id)
    }

    @PostMapping("/{id}/suspend")
    @RequiresPermission(value = ["tenant:user:update"])
    @Operation(summary = "暂停用户", description = "暂停用户，暂停后无法登录；存量 token 即时断流（授权记录删除 + jti 拉黑）")
    fun suspendUser(@PathVariable id: String) {
        val tenantId = RequestContext.requireTenantId()
        val membership = requireTenantMembership(id, tenantId)

        // 018：统一走 service 路径——发 MembershipUpdatedEvent（webhook → user.disabled）
        // + 删授权记录 + jti 拉黑 + 状态缓存失效；此前直改仓储行导致三者全部脱节
        membershipBaseService.updateByUuid(id, null, 0)
        logger.info("租户用户暂停: membershipUuid={}, membershipId={}", id, membership.id)
    }

    @PostMapping("/{id}/activate")
    @RequiresPermission(value = ["tenant:user:update"])
    @Operation(summary = "激活用户", description = "激活已暂停的用户")
    fun activateUser(@PathVariable id: String) {
        val tenantId = RequestContext.requireTenantId()
        val membership = requireTenantMembership(id, tenantId)

        membershipBaseService.updateByUuid(id, null, 1)
        logger.info("租户用户激活: membershipUuid={}, membershipId={}", id, membership.id)
    }

    @PostMapping("/{id}/clear-phone")
    @RequiresPermission(value = ["tenant:user:update"])
    @Operation(
        summary = "清空用户手机号",
        description = "置空 membership.phone（updateUser 对空值跳过、无法表达清空；" +
            "供 外部 IAM 标识摘除/手机号改挂的权威侧收敛，等保 P2 配套端点）"
    )
    fun clearUserPhone(@PathVariable id: String) {
        val tenantId = RequestContext.requireTenantId()
        val membership = requireTenantMembership(id, tenantId)

        // legacy ERP sidecar bridge：源端托管成员只读（同步管线自身经 BridgeSyncContext 放行）
        sourceManagedGuard?.assertWritable(BridgeEntityType.USER, listOfNotNull(membership.id))

        membership.phone = null
        membershipRepository.updateMembership(membership)
        logger.info("租户用户清空手机号: membershipUuid={}, membershipId={}", id, membership.id)
    }

    /**
     * AI 离职交接检查单（只读，不落库）
     */
    @PostMapping("/{id}/offboarding-checklist")
    @RequiresPermission(value = ["tenant:user:list"])
    @Operation(
        summary = "AI 离职交接检查单",
        description = "盘点成员资产（角色/名下 API keys/负责部门/身份源绑定），" +
            "LLM 生成移交摘要与关注项；清单为真实查询行，处置仍走对应管理端点。" +
            "未配置 uiam.ai.llm 时报 AI_NOT_CONFIGURED"
    )
    fun offboardingChecklist(@PathVariable id: String): OffboardingChecklistResp {
        val tenantId = RequestContext.requireTenantId()
        requireTenantMembership(id, tenantId)
        return offboardingChecklistService.generate(id)
    }

    @PostMapping("/{id}/reset-password")
    @RequiresPermission(value = ["tenant:user:reset_password"])
    @Operation(summary = "重置密码", description = "管理员重置用户密码（成员无密码凭证行时新建，D8）")
    fun resetPassword(
        @PathVariable id: String,
        @Valid @RequestBody req: ResetPasswordReq
    ) {
        val tenantId = RequestContext.requireTenantId()
        val membership = requireTenantMembership(id, tenantId)

        // 评审补强：两支同口径强度校验（与 updatePassword 漏斗完全一致的问题码与 detail）。
        // updatePassword 分支内含该校验，但 D8 新建分支此前只拦长度 <6，弱口令（如 aaaaaa）
        // 会被落成可用凭证——校验先于分支，两个分支行为一致。
        val validationResult = PasswordUtils.validatePassword(req.newPassword)
        if (!validationResult.isValid) {
            throwError(
                ErrorCodeEnum.PASSWORD_POLICY_VIOLATION,
                "密码不符合安全要求: ${validationResult.suggestions.joinToString(", ")}"
            )
        }

        // D8：成员没有密码凭证行时新建（ERP 同步未登录成员此前 404，HR 无法给他们设密码）
        val credential = credentialBaseService.getByMembershipId(membership.id!!, "PASSWORD")
        if (credential != null) {
            // updatePassword 是 D7 漏斗：写入新哈希并清除一次性密码标记
            credentialBaseService.updatePassword(credential.id.toString(), req.newPassword)
        } else {
            credentialBaseService.createPasswordCredentialForMembership(
                membershipId = membership.id!!,
                tenantId = tenantId,
                identifier = membership.username ?: "",
                password = req.newPassword,
            )
        }
        logger.info("租户用户密码重置: membershipUuid={}, hadCredential={}", id, credential != null)
    }

    /**
     * HR 签发一次性重置密码（D2）。
     *
     * 201 `OneTimePasswordResp {password, expires_at}`：明文只在本次响应出现一次，
     * 服务端只留 BCrypt hash 与 24 小时有效期标记；成员没有密码凭证行时新建，
     * 有则替换哈希并打标记。员工首次登录必须用该口令改密（所有登录入口统一
     * 403 password_change_required，D5），改密 204 后即可用新密码登录。
     */
    @PostMapping("/{id}/one-time-passwords")
    @ResponseStatus(HttpStatus.CREATED)
    @RequiresPermission(value = ["tenant:user:reset_password"])
    @Operation(
        summary = "签发一次性密码",
        description = "HR 为成员签发一次性重置密码（24 小时有效）；用临时密码登录会被要求改密（403 password_change_required）"
    )
    @Audited(
        type = AuditTypeEnum.SECURITY,
        action = AuditActionEnum.PASSWORD_RESET,
        module = "租户用户管理",
        description = "签发一次性密码",
        riskLevel = RiskLevelEnum.HIGH,
        recordParams = false,
        recordBody = false,
        sensitiveFields = ["password"],
    )
    fun issueOneTimePassword(@PathVariable id: String): net.uiam.authn.domain.resp.OneTimePasswordResp {
        val tenantId = RequestContext.requireTenantId()
        val membership = requireTenantMembership(id, tenantId)

        val membershipId = membership.id
            ?: throwError(ErrorCodeEnum.MEMBERSHIP_NOT_FOUND, "用户内部标识缺失")
        // 签发者 membership uuid（D1 标记 issued_by；操作者 id 为其 membership 内部 id）
        val issuedBy = RequestContext.getUserId()?.let { membershipBaseService.getById(it)?.id }

        val resp = oneTimePasswordService.issueForMembership(
            membershipId = membershipId,
            tenantId = tenantId,
            identifier = membership.username ?: "",
            issuedByMembershipUuid = issuedBy,
        )
        logger.info("租户用户一次性密码签发: membershipUuid={}", id)
        return resp
    }

    @GetMapping("/{id}/attribute-values")
    @RequiresPermission(value = ["tenant:user:list"])
    @Operation(summary = "查询用户扩展属性值", description = "返回当前角色可见的扩展属性值（含选项 uuid 翻译）")
    fun getFieldValues(@PathVariable id: String): PageResult<AttributeValueResp> {
        val tenantId = RequestContext.requireTenantId()
        val membership = requireTenantMembership(id, tenantId)

        return (fieldValuesService.getFieldValues(membership, currentUserRoleIds())).toPageAll()
    }

    @PutMapping("/{id}/attribute-values")
    @RequiresPermission(value = ["tenant:user:update"])
    @Operation(summary = "替换用户扩展属性值", description = "按 fieldUuid 键控合并；null/空值=删除；角色 editable 门禁；返回受影响行数")
    fun replaceFieldValues(
        @PathVariable id: String,
        @RequestBody req: ReplaceFieldValuesReq
    ): Int {
        val tenantId = RequestContext.requireTenantId()
        val membership = requireTenantMembership(id, tenantId)

        val affected = fieldValuesService.replaceFieldValues(
            tenantId = membership.tenantId ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "用户缺少租户上下文"),
            spaceId = membership.spaceId ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "用户缺少空间上下文"),
            membershipId = membership.id ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的用户ID"),
            values = req.values,
            roleIds = currentUserRoleIds()
        )

        logger.info("租户用户扩展属性值更新: membershipUuid={}, fields={}, affected={}", id, req.values.keys, affected)
        return affected
    }

    @PostMapping("/{id}/tag-suggestions")
    @RequiresPermission(value = ["tenant:user:list"])
    @Operation(
        summary = "AI 建议标签",
        description = "LLM 依据成员资料、组织路径与空间标签体系建议应挂标签值（只读不落库）；确认后经 PUT /{id}/attribute-values 回写"
    )
    fun suggestTags(@PathVariable id: String): MemberTagSuggestionResp {
        return memberTagSuggestionService.suggest(id)
    }

    @GetMapping("/stats")
    @RequiresPermission(value = ["tenant:user:list"])
    @Operation(summary = "用户统计", description = "获取租户用户统计数据")
    fun getUserStats(): UserStatsResp {
        val tenantId = RequestContext.requireTenantId()
        val allMembers = membershipRepository.listMembershipsByTenant(tenantId)

        val active = allMembers.count { it.status == 1 }
        val suspended = allMembers.count { it.status == 0 }
        val invited = allMembers.count { it.status == 2 }
        val byType = allMembers.groupingBy { it.memberType ?: "UNKNOWN" }
            .eachCount()

        return UserStatsResp(
            total = allMembers.size,
            active = active,
            suspended = suspended,
            invited = invited,
            byType = byType
        )
    }
}
