package net.uiam.server.service

import tools.jackson.databind.ObjectMapper
import org.springframework.beans.factory.annotation.Qualifier
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import net.uiam.authn.domain.req.ApplicationCreateReq
import net.uiam.authn.repository.ApplicationRepository
import net.uiam.authn.service.IApplicationAdminService
import net.uiam.authn.service.IApplicationSpaceService
import net.uiam.authn.service.ICredentialBaseService
import net.uiam.authz.domain.req.CreateRoleReq
import net.uiam.authz.domain.req.PermissionCreateReq
import net.uiam.authz.service.IRoleService
import net.uiam.authz.service.ITenantPermissionService
import net.uiam.connector.core.service.ConnectorConfigService
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.req.SpaceCreateReq
import net.uiam.core.domain.req.TenantCreateReq
import net.uiam.core.domain.resp.SpaceResp
import net.uiam.core.domain.resp.TenantResp
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.repository.SpaceRepository
import net.uiam.core.service.identity.IMembershipInternalService
import net.uiam.core.service.system.ITenantService
import net.uiam.core.service.tenant.ITenantSettingsService
import net.uiam.core.service.user.ISpaceService
import net.uiam.server.domain.req.TenantProvisionReq
import net.uiam.server.domain.resp.AdminSection
import net.uiam.server.domain.resp.ApplicationSection
import net.uiam.server.domain.resp.ConnectorSection
import net.uiam.server.domain.resp.ItemSection
import net.uiam.server.domain.resp.PermissionSection
import net.uiam.server.domain.resp.SpaceSection
import net.uiam.server.domain.resp.TenantProvisionResp
import net.uiam.server.domain.resp.TenantSection
import java.time.LocalDateTime

/**
 * 企业开通编排（spec 2026-09-07 Part A）。
 *
 * 范式照抄 SystemInitService：service 内切 RequestContext；上下文切换走
 * withTenantContext 的 snapshot/restore（finally 恢复进入前快照，不 clear 整个 ThreadLocal）；
 * 幂等键 = tenant.code，重复调用逐节返回 EXISTED。
 *
 * 应用节（Task 6）：幂等键 = name（payload 约定 name 含企业上下文；client_id 即 code 全局唯一），
 * 命中返回 EXISTED 不重建、不泄 secret（client_secret 仅创建当次返回一次）；
 * 新建后按 default_space_code 绑空间（解析不到对应空间则跳过绑定不报错）。
 * 连接器节（Task 6）：按 space+type 恒 upsert，状态恒 UPSERTED；
 * space_code 解析不到对应空间 → VALIDATION_ERROR 整单失败（单事务回滚）。
 */
@Service
class TenantProvisioningService(
    private val tenantService: ITenantService,
    private val spaceService: ISpaceService,
    private val membershipInternalService: IMembershipInternalService,
    private val credentialBaseService: ICredentialBaseService,
    private val roleService: IRoleService,
    private val tenantSettingsService: ITenantSettingsService,
    private val applicationAdminService: IApplicationAdminService,
    private val applicationSpaceService: IApplicationSpaceService,
    private val permissionService: ITenantPermissionService,
    private val connectorConfigService: ConnectorConfigService,
    private val spaceRepository: SpaceRepository,
    @Qualifier("internalJsonMapper")
    private val objectMapper: ObjectMapper,
    private val applicationRepository: ApplicationRepository
) {

    @Transactional(rollbackFor = [Exception::class])
    fun provision(request: TenantProvisionReq): TenantProvisionResp {
        val (tenant, tenantStatus) = resolveTenant(request)
        val tenantId = tenant.internalId
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "租户内部ID为空: %s", request.code)
        val tenantCode = tenant.code ?: request.code

        val spaceSpecs = request.spaces ?: listOf(
            TenantProvisionReq.SpaceSpec("staff", "员工空间", "eiam", "tenant"),
            TenantProvisionReq.SpaceSpec("portal", "客户空间", "ciam", "tenant")
        )
        val spaceResults = spaceSpecs.map { resolveSpace(tenantId, tenantCode, it) }
        val spaceIdByCode = spaceResults.associate { it.second.code to it.third }
        // Task 6 应用节 default_space_code → grantAccess 绑定用（space code → SpaceResp.id uuid）
        val spaceUuidByCode = spaceResults.associate { it.second.code to it.second.id }

        val adminSection = request.admin?.takeIf { it.mode == "NEW" }?.let {
            val adminSpaceId = spaceIdByCode.values.firstOrNull()
                ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "管理员需要一个空间，spaces 不能为空: %s", request.code)
            val (section, membershipId) = provisionAdmin(tenantId, tenantCode, adminSpaceId, it)
            if (section.status == "CREATED" && membershipId != null) {
                // spec A3：管理员创建成功后，各开通空间 owner_id 全部置管理员
                // （provisionAdmin 只管建号/授权/凭证，owner 标记范围由调用方按语义圈定）
                spaceIdByCode.values.forEach { sid ->
                    markSpacesOwner(tenantId, tenantCode, sid, membershipId)
                }
            }
            section
        }

        // ---- 权限码登记（P0）：roles 引用的 code 并入导入集（幂等重导入返回 uuid） ----
        val effectivePerms = buildList {
            addAll(request.permissions.orEmpty())
            request.roles.orEmpty().forEach { role ->
                role.permissions.forEach { code ->
                    if (none { it.code == code }) {
                        add(TenantProvisionReq.PermissionSpec(code = code, name = code))
                    }
                }
            }
        }
        val (permSections, permUuidByCode) =
            provisionPermissions(tenantId, tenantCode, spaceIdByCode, effectivePerms)

        // ---- 角色模板（P1）：无 scope 自定义角色；EXISTED 不重写授权（防覆盖开通后的人工调整） ----
        val roleSections = request.roles.orEmpty().map { spec ->
            val existing = withTenantContext(tenantId, tenantCode) {
                roleService.getByCode(tenantId, spec.code)
            }
            if (existing != null) {
                ItemSection(existing.id, spec.code, "EXISTED")
            } else {
                // 权限解析先于角色创建：引用未登记权限码时整单失败（VALIDATION_ERROR，单事务回滚）
                val permUuids = spec.permissions.map { code ->
                    permUuidByCode[code]
                        ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "权限码未登记: %s", code)
                }
                val created = withTenantContext(tenantId, tenantCode) {
                    roleService.create(
                        CreateRoleReq(
                            tenantId = tenantId, code = spec.code, name = spec.name,
                            type = "CUSTOM", description = spec.description,
                            allPermissionsScope = null
                        )
                    )
                }
                val createdRoleId = created.internalId
                    ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "角色内部ID为空: %s", spec.code)
                if (permUuids.isNotEmpty()) {
                    withTenantContext(tenantId, tenantCode) {
                        roleService.assignPermissions(
                            createdRoleId, permUuids, createdBy = RequestContext.getUserId()
                        )
                    }
                }
                ItemSection(created.id, spec.code, "CREATED")
            }
        }

        // ---- 应用节（Task 6）：name 幂等；新建后绑空间（default_space_code 解析不到则跳过绑定不报错） ----
        val appSections = request.applications.orEmpty().map { spec ->
            val existing = applicationRepository.findAppByName(tenantId, spec.name)
            if (existing != null) {
                // 已有应用不重建；client_secret 仅创建当次返回，EXISTED 节不带 secret
                ApplicationSection(
                    existing.uuid
                        ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "已存在应用 uuid 缺失: %s", spec.name),
                    existing.clientId
                        ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "已存在应用 clientId 缺失: %s", spec.name),
                    null,
                    "EXISTED"
                )
            } else {
                val created = applicationAdminService.createApplication(
                    tenantId.toString(),
                    ApplicationCreateReq(
                        code = spec.code, name = spec.name, description = spec.description,
                        appType = spec.appType, redirectUris = spec.redirectUris,
                        grantTypes = spec.grantTypes, scopes = spec.scopes,
                        // 品牌字段（logo/home/privacy/terms）开通节不携带，显式 null（无默认值参数）
                        logoUrl = null, homeUrl = null, privacyUrl = null, termsUrl = null,
                        defaultSpaceCode = spec.defaultSpaceCode
                    )
                )
                spec.defaultSpaceCode?.let { sc ->
                    spaceUuidByCode[sc]?.let { su ->
                        // grantAccess 内部链路（findAppByUuid/findSpaceBinding）走 andTenantIdIfScoped
                        // 谓词：外层 HTTP 请求若携带其他租户上下文会过滤掉刚建好的新租户应用/空间，
                        // 必须与本类其他租户敏感调用一致切回本租户上下文（snapshot/restore）
                        withTenantContext(tenantId, tenantCode) {
                            applicationSpaceService.grantAccess(created.id ?: "", su)
                        }
                    }
                }
                ApplicationSection(
                    created.id
                        ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "新建应用 uuid 缺失: %s", spec.name),
                    created.clientId
                        ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "新建应用 clientId 缺失: %s", spec.name),
                    created.clientSecret,
                    "CREATED"
                )
            }
        }

        // ---- 连接器节（Task 6）：按 space+type 恒 upsert，状态恒 UPSERTED ----
        val connectorSections = request.connectors.orEmpty().map { spec ->
            val spaceId = spaceIdByCode[spec.spaceCode]
                ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "连接器指向的空间不存在: %s", spec.spaceCode)
            connectorConfigService.saveConfig(
                spaceId = spaceId, type = spec.type, name = spec.name ?: spec.type,
                configJson = objectMapper.writeValueAsString(spec.config),
                enabled = spec.enabled, userId = null, tenantId = tenantId
            )
            ConnectorSection(spec.spaceCode, spec.type, "UPSERTED")
        }

        // -1/-1 对齐 SystemInitService：配额由 tenant_tenants.quota_* 承载，settings 不设隐性上限
        // 仅首次创建时初始化：EXISTED 重调不得重置 tenant_settings（幂等重调不产生副作用）
        if (tenantStatus == "CREATED") {
            tenantSettingsService.initTenantSettings(tenantId, maxUsers = -1, maxSpaces = -1)
        }

        return TenantProvisionResp(
            tenant = TenantSection(
                tenant.id ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "租户 uuid 缺失: %s", tenantCode),
                tenantCode,
                tenantStatus
            ),
            spaces = spaceResults.map { (status, space, _) ->
                SpaceSection(uuid = space.id, code = space.code, mode = space.mode, status = status)
            },
            admin = adminSection,
            roles = roleSections,
            applications = appSections,
            connectors = connectorSections,
            permissions = permSections
        )
    }

    /** LATER 补绑管理员（POST /sysv1/tenants/{uuid}/admin） */
    @Transactional(rollbackFor = [Exception::class])
    fun bindAdmin(tenantUuid: String, admin: TenantProvisionReq.AdminSpec): AdminSection {
        val tenant = tenantService.getTenantByUuid(tenantUuid)
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "租户不存在: %s", tenantUuid)
        val tenantId = tenant.internalId
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "租户内部ID为空")
        val tenantCode = tenant.code ?: ""
        val firstSpace = withTenantContext(tenantId, tenantCode) {
            spaceService.getByCode(tenantId, "staff")
                ?: spaceService.getByCode(tenantId, "portal")
        } ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "租户尚无空间，无法绑定管理员")
        val firstSpaceId = firstSpace.internalId
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "空间内部ID为空: %s", firstSpace.code)
        val (section, membershipId) = provisionAdmin(tenantId, tenantCode, firstSpaceId, admin)
        if (section.status == "CREATED" && membershipId != null) {
            // 补绑路径仅标落位空间（provision 全量标记逻辑见 provision() 内 admin 节）
            markSpacesOwner(tenantId, tenantCode, firstSpaceId, membershipId)
        }
        return section
    }

    /**
     * 建号 + 授权 + 发凭证；不标记空间 owner（由调用方圈定标记范围）。
     * 返回 `(清单节, 管理员 membership 内部 id)`——EXISTED 路径无新建 id，为 `null`。
     */
    internal fun provisionAdmin(
        tenantId: Long, tenantCode: String, spaceId: Long, admin: TenantProvisionReq.AdminSpec
    ): Pair<AdminSection, Long?> {
        val username = admin.username
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "管理员模式为 NEW 时 username 必填")
        val password = admin.password
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "管理员模式为 NEW 时 password 必填")

        val existing = withTenantContext(tenantId, tenantCode) {
            membershipInternalService.getByIdentifierInTenant(tenantId, username)
        }
        if (existing != null) {
            return AdminSection(
                existing.uuid
                    ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "已存在管理员 uuid 缺失: %s", username),
                username,
                "EXISTED"
            ) to null
        }

        val membership = withTenantContext(tenantId, tenantCode) {
            membershipInternalService.createWithProfile(
                tenantId = tenantId, spaceId = spaceId, username = username,
                email = admin.email, phone = admin.phone, displayName = admin.displayName,
                memberType = MembershipEntity.MEMBER_TYPE_ADMIN
            )
        }
        val membershipId = membership.id
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "管理员成员创建失败（内部ID为空）: %s", username)
        // 凭据与角色分配必须在新租户上下文内：真实 HTTP 链路下 /sysv1/** 的 TenantResolverFilter
        // 会注入 system 租户上下文，裸调会让 resolveSubjectTenantId 的 membership 查询被
        // system 作用域过滤掉（运行时锚定 2026-09-08 实测 404）。
        withTenantContext(tenantId, tenantCode) {
            credentialBaseService.createPasswordCredentialForMembership(
                membershipId = membershipId, tenantId = tenantId, identifier = username, password = password
            )
            val tenantAdminRole = roleService.getByCode(0L, "tenant_admin")
                ?: roleService.getByCode(tenantId, "tenant_admin")
                ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "内置角色 tenant_admin 缺失，请先完成系统初始化")
            val tenantAdminRoleId = tenantAdminRole.internalId
                ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "内置角色 tenant_admin 内部ID为空")
            roleService.assignToUser(
                membershipId, tenantAdminRoleId, createdBy = membershipId, spaceId = null
            )
        }
        return AdminSection(
            membership.uuid
                ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "管理员 uuid 缺失: %s", username),
            username,
            "CREATED"
        ) to membershipId
    }

    /**
     * 权限码登记（P0）。
     *
     * PermissionSpec 按 [TenantProvisionReq.PermissionSpec.spaceCode] 分组（缺省 = 第一个空间），
     * 每组在对应空间上下文内调 batchImportPermissions（幂等键 = code，同空间重导入返回
     * EXISTED 且仍带 permission_id）。返回 manifest 节与 `code → 权限 uuid` 映射
     * （CREATED/EXISTED 都取 permission_id，供角色节把权限码解析成 uuid）。
     *
     * 语义约束：batchImportPermissions 内部读 RequestContext.requireTenantId()/requireSpaceId()，
     * 必须经 withTenantContext 包上下文调用；单条 FAILED 的 item 不带 uuid，
     * 角色节解析不到时整单失败。
     */
    private fun provisionPermissions(
        tenantId: Long,
        tenantCode: String,
        spaceIdByCode: Map<String, Long>,
        specs: List<TenantProvisionReq.PermissionSpec>
    ): Pair<List<PermissionSection>, Map<String, String>> {
        if (specs.isEmpty()) {
            return emptyList<PermissionSection>() to emptyMap()
        }
        val defaultSpaceId = spaceIdByCode.values.firstOrNull()
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "权限登记需要一个空间，spaces 不能为空")
        val sections = mutableListOf<PermissionSection>()
        val uuidByCode = mutableMapOf<String, String>()
        specs.groupBy { it.spaceCode }.forEach { (spaceCode, group) ->
            val spaceId = when (spaceCode) {
                null -> defaultSpaceId
                else -> spaceIdByCode[spaceCode]
                    ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "权限所属空间不存在: %s", spaceCode)
            }
            val imported = withTenantContext(tenantId, tenantCode, spaceId) {
                permissionService.batchImportPermissions(
                    group.map { spec ->
                        PermissionCreateReq(
                            code = spec.code, name = spec.name, type = spec.type,
                            path = spec.path, method = spec.method, description = spec.description
                        )
                    }
                )
            }
            imported.items.forEach { item ->
                sections += PermissionSection(item.code, item.status)
                item.permissionId?.let { uuidByCode.putIfAbsent(item.code, it) }
            }
        }
        return sections to uuidByCode
    }

    private fun resolveTenant(request: TenantProvisionReq): Pair<TenantResp, String> {
        tenantService.getTenantByCode(request.code)?.let { return it to "EXISTED" }
        val created = tenantService.createTenant(
            TenantCreateReq(
                code = request.code, name = request.name, type = "ENTERPRISE",
                expireTime = request.expireTime, quotaUsers = request.quotaUsers, quotaSpaces = request.quotaSpaces
            )
        )
        return created to "CREATED"
    }

    private fun resolveSpace(
        tenantId: Long, tenantCode: String, spec: TenantProvisionReq.SpaceSpec
    ): Triple<String, SpaceResp, Long> {
        val existing = withTenantContext(tenantId, tenantCode) { spaceService.getByCode(tenantId, spec.code) }
        if (existing != null) {
            val existingId = existing.internalId
                ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "已存在空间内部ID为空: %s", spec.code)
            return Triple("EXISTED", existing, existingId)
        }
        val created = withTenantContext(tenantId, tenantCode) {
            spaceService.createSpace(
                SpaceCreateReq(
                    code = spec.code, name = spec.name, mode = spec.mode, tier = spec.tier
                )
            )
        }
        val createdId = created.internalId
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "新建空间内部ID为空: %s", spec.code)
        return Triple("CREATED", created, createdId)
    }

    /** owner_id 更新照抄 SystemInitService.updateSpaceOwner 的 SpaceRepository 写法（同文件 :386-394） */
    private fun markSpacesOwner(tenantId: Long, tenantCode: String, spaceId: Long, ownerId: Long) {
        withTenantContext(tenantId, tenantCode) {
            val spaceEntity = spaceRepository.findSpaceById(spaceId) ?: return@withTenantContext
            spaceEntity.ownerId = ownerId
            spaceEntity.updatedAt = LocalDateTime.now()
            spaceRepository.updateSpace(spaceEntity)
        }
    }

    /**
     * 在指定租户上下文中执行 [block]。
     *
     * snapshot/restore 范式照抄 `TenantContextExtensions.runWithTenantId`/`runAsSystem`：
     * 进入前取 [RequestContext.getSnapshot]，finally 里 [RequestContext.restoreFrom] 恢复，
     * 不做 `RequestContext.clear()`——否则会移除整个 ThreadLocal（含外层 HTTP 请求的
     * userId/space 等状态），第一个块退出后本次请求剩余步骤全部失去上下文。
     */
    internal fun <T> withTenantContext(
        tenantId: Long, tenantCode: String, spaceId: Long? = null, block: () -> T
    ): T {
        val snapshot = RequestContext.getSnapshot()
        RequestContext.setTenant(tenantId, tenantCode)
        spaceId?.let { RequestContext.setSpaceId(it) }
        return try {
            block()
        } finally {
            RequestContext.restoreFrom(snapshot)
        }
    }
}
