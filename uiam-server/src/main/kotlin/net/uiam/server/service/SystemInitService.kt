package net.uiam.server.service

import net.uiam.authn.domain.req.ApplicationCreateReq
import net.uiam.authn.service.IApplicationAdminService
import net.uiam.authn.service.ICredentialBaseService
import net.uiam.authn.tracker.RedisLoginAttemptTracker
import net.uiam.authz.domain.enums.DataScopeEnum
import net.uiam.authz.domain.enums.SpecialRoleEnum
import net.uiam.authz.domain.req.CreateRoleReq
import net.uiam.authz.domain.resp.RoleResp
import net.uiam.authz.service.IRoleService
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.entity.TenantConfigEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.req.SpaceCreateReq
import net.uiam.core.domain.req.TenantCreateReq
import net.uiam.core.domain.resp.SpaceResp
import net.uiam.core.domain.resp.TenantResp
import net.uiam.core.domain.resp.UserResp
import net.uiam.core.exception.throwError
import net.uiam.core.repository.SpaceRepository
import net.uiam.core.service.identity.IMembershipInternalService
import net.uiam.core.service.system.ITenantConfigService
import net.uiam.core.service.system.ITenantService
import net.uiam.core.service.tenant.ITenantSettingsService
import net.uiam.core.service.user.ISpaceService
import net.uiam.dept.domain.enums.OrganizationTypeEnum
import net.uiam.dept.domain.req.CreateOrgReq
import net.uiam.dept.domain.resp.OrganizationResp
import net.uiam.dept.service.IOrganizationService
import net.uiam.server.domain.req.SystemInitReq
import net.uiam.server.domain.resp.SystemInitResp
import net.uiam.server.domain.resp.SystemInitStatusResp
import org.slf4j.LoggerFactory
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Propagation
import org.springframework.transaction.annotation.Transactional
import java.time.LocalDateTime
import java.time.OffsetDateTime

/**
 * 系统初始化服务
 *
 * 独立的启动模块，负责系统首次启动时的初始化工作
 *
 * @author UIAM Team
 * @since 2026-02-09
 */
@Service
class SystemInitService(
    private val tenantService: ITenantService,
    private val spaceService: ISpaceService,
    private val roleService: IRoleService,
    private val organizationService: IOrganizationService,
    private val tenantConfigService: ITenantConfigService,
    private val spaceRepository: SpaceRepository,
    private val applicationService: IApplicationAdminService,
    private val tenantSettingsService: ITenantSettingsService,
    private val membershipInternalService: IMembershipInternalService,
    private val credentialBaseService: ICredentialBaseService,
    private val redisLoginAttemptTracker: RedisLoginAttemptTracker
) {

    private val logger = LoggerFactory.getLogger(SystemInitService::class.java)

    companion object {
        // 系统配置键
        const val CONFIG_SYSTEM_INITIALIZED = "system.initialized"
        const val CONFIG_INIT_TIME = "system.init_time"
        const val CONFIG_SUPER_ADMIN_USER_ID = "system_admin.user_id"
        const val CONFIG_SUPER_ADMIN_ROLE_ID = "system_admin.role_id"
        const val CONFIG_SYSTEM_VERSION = "system.version"
        const val SYSTEM_VERSION = "1.0.0"
    }

    fun isSystemInitialized(): Boolean {
        try {
            val systemTenant = tenantService.getTenantByCode("system") ?: return false

            val tenantId = systemTenant.internalId ?: return false
            val config = tenantConfigService.getEntity(tenantId, CONFIG_SYSTEM_INITIALIZED)
            return config?.value == "true"
        } catch (e: Exception) {
            logger.error("检查系统初始化状态失败", e)
            return false
        }
    }

    fun getInitStatus(): SystemInitStatusResp {
        val initialized = isSystemInitialized()

        return if (initialized) {
            val systemTenant = tenantService.getTenantByCode("system")
            val tenantId = systemTenant?.internalId

            val initTimeConfig = tenantId?.let { tenantConfigService.getEntity(it, CONFIG_INIT_TIME) }
            val superAdminUserId = tenantId?.let { tenantConfigService.getEntity(it, CONFIG_SUPER_ADMIN_USER_ID) }
            val version = tenantId?.let { tenantConfigService.getEntity(it, CONFIG_SYSTEM_VERSION) }

            SystemInitStatusResp(
                initialized = true,
                initializedAt = initTimeConfig?.value?.let { OffsetDateTime.parse(it) },
                systemTenantId = systemTenant?.id,
                superAdminUserId = superAdminUserId?.value,
                version = version?.value,
                canReinitialize = isDevEnvironment()
            )
        } else {
            SystemInitStatusResp(
                initialized = false,
                canReinitialize = true
            )
        }
    }

    @Transactional(rollbackFor = [Exception::class])
    fun initializeSystem(request: SystemInitReq): SystemInitResp {
        logger.info("开始系统初始化...")

        // 1. 检查是否已初始化（调用方可触发：重复初始化 → 409 业务码，不再裸异常落 500）
        if (isSystemInitialized() && !request.force) {
            throwError(ErrorCodeEnum.RESOURCE_ALREADY_EXISTS, "系统已经初始化，不能重复初始化")
        }

        val initializedAt = OffsetDateTime.now()

        // 2. 创建或获取系统租户
        val systemTenant = createSystemTenant(request.systemName)
        logger.info("系统租户创建成功: tenantUuid={}, tenantId={}", systemTenant.id, systemTenant.internalId)

        val tenantId = systemTenant.internalId ?: throw IllegalStateException("租户创建失败，内部ID为空")

        // 3. 查询超级系统管理员角色（由 Liquibase 迁移创建）
        val superAdminRole = getSuperAdminRole(tenantId)
        logger.info("系统管理员角色查询成功: roleId={}, allPermissionsScope={}", superAdminRole.id, superAdminRole.allPermissionsScope)
        val superAdminRoleUuid = superAdminRole.id ?: throw IllegalStateException("角色 UUID 为空")
        val superAdminRoleId = superAdminRole.internalId ?: throw IllegalStateException("角色内部 ID 为空")

        // 4. 先创建默认空间（用户需要关联到空间）
        val defaultSpace = createDefaultSpace(systemTenant, 0L)  // ownerId 将在后续更新
        logger.info("默认空间创建成功: spaceUuid={}, spaceId={}", defaultSpace.id, defaultSpace.internalId)
        val defaultSpaceId = defaultSpace.internalId ?: throw IllegalStateException("默认空间内部ID为空")

        // 5. 创建默认组织
        val defaultOrg = createDefaultOrganization(systemTenant.id!!)
        logger.info("默认组织创建成功: orgId={}", defaultOrg.id)

        // 6. 创建默认管理员用户（关联到默认空间）
        val adminUser = createAdminUser(systemTenant, request, defaultSpaceId)
        logger.info("管理员用户创建成功: userUuid={}, userId={}", adminUser.id, adminUser.internalId)

        val adminUserId = adminUser.internalId ?: throw IllegalStateException("用户创建失败，内部ID为空")

        // 7. 更新空间所有者为管理员用户
        updateSpaceOwner(defaultSpaceId, adminUserId)

        // 清除管理员的登录锁定记录（避免首次登录被锁定）
        val adminIdentifier = "${tenantId}:${request.adminUsername}"
        try {
            redisLoginAttemptTracker.unlock(adminIdentifier)
            logger.info("清除管理员登录锁定记录: identifier={}", adminIdentifier)
        } catch (e: Exception) {
            logger.warn("清除登录锁定失败（可能不存在）: {}", e.message)
        }

        // 8. 将管理员用户关联到默认组织（暂时跳过，组织关联是可选功能）
        // TODO: 实现独立的事务处理逻辑来组织关联
        // addUserToOrganization(adminUserId, defaultOrg.id!!, true)
        logger.info("跳过组织关联步骤（可选功能，后续可单独关联）")

        // 9. 为管理员分配角色（system_admin + tenant_admin + space_admin）
        assignAllAdminRoles(adminUserId, superAdminRoleId, tenantId, defaultSpaceId)

        // 10. 创建系统配置
        createSystemConfigs(
            tenantId,
            adminUserId,
            superAdminRoleId,
            initializedAt
        )

        // 11. 创建 OAuth2 登录客户端
        createLoginClient(systemTenant)
        logger.info("OAuth2 登录客户端创建成功")

        // 12. 初始化租户设置
        tenantSettingsService.initTenantSettings(tenantId, maxUsers = -1, maxSpaces = -1)
        logger.info("租户设置初始化成功")

        // 13. 返回初始化结果
        return SystemInitResp(
            systemTenantId = systemTenant.id ?: tenantId.toString(),
            adminUserId = adminUser.id ?: adminUserId.toString(),
            systemAdminRoleId = superAdminRoleUuid,
            initialConfig = mapOf<String, Any>(
                "systemTenantId" to (systemTenant.id ?: tenantId.toString()),
                "adminUserId" to (adminUser.id ?: adminUserId.toString()),
                "superAdminRoleId" to superAdminRoleUuid,
                "defaultSpaceId" to (defaultSpace.id ?: defaultSpaceId.toString())
            ),
            initializedAt = initializedAt,
            defaultSpaceId = defaultSpace.id ?: defaultSpaceId.toString()
        )
    }

    @Transactional(rollbackFor = [Exception::class])
    fun resetSystemInitialization(request: SystemInitReq): SystemInitResp {
        // 仅开发环境允许重置（调用方可触发：生产调用 → operation_not_allowed 400）
        if (!isDevEnvironment()) {
            throwError(ErrorCodeEnum.OPERATION_NOT_ALLOWED, "仅开发环境允许重置系统初始化")
        }

        logger.warn("开始重置系统初始化（危险操作）...")

        // 清除系统配置（触发重新初始化）
        val systemTenant = tenantService.getTenantByCode("system")
        if (systemTenant != null) {
            val tenantId = systemTenant.internalId ?: throw IllegalStateException("租户ID为空")
            tenantConfigService.set(
                tenantId = tenantId,
                key = CONFIG_SYSTEM_INITIALIZED,
                value = "false",
                dataType = TenantConfigEntity.TYPE_BOOLEAN,
                operatorId = null
            )
        }

        // 执行初始化
        return initializeSystem(request)
    }

    /**
     * 为管理员分配所有管理角色（system_admin + tenant_admin + space_admin）
     */
    private fun assignAllAdminRoles(
        adminUserId: Long,
        systemAdminRoleId: Long,
        tenantId: Long,
        spaceId: Long
    ) {
        // 1. system_admin
        roleService.assignToUser(adminUserId, systemAdminRoleId, adminUserId, spaceId)
        logger.info("角色分配成功: system_admin, roleId={}", systemAdminRoleId)

        // 2. tenant_admin（Liquibase 创建全局模板，tenant_id=0；兼容旧租户级数据回退查询）
        val tenantAdminRole = roleService.getByCode(0L, SpecialRoleEnum.TENANT_ADMIN.code)
            ?: roleService.getByCode(tenantId, SpecialRoleEnum.TENANT_ADMIN.code)
        if (tenantAdminRole != null) {
            roleService.assignToUser(
                adminUserId,
                tenantAdminRole.internalId ?: throw IllegalStateException("tenant_admin 内部角色ID为空"),
                adminUserId,
                spaceId
            )
            logger.info("角色分配成功: tenant_admin, roleId={}", tenantAdminRole.id)
        } else {
            logger.warn("tenant_admin 角色未找到，跳过分配: tenantId={}", tenantId)
        }

        // 3. space_admin（Liquibase 创建，tenant_id=0）
        val spaceAdminRole = roleService.getByCode(0L, SpecialRoleEnum.SPACE_ADMIN.code)
            ?: roleService.getByCode(tenantId, SpecialRoleEnum.SPACE_ADMIN.code)
        if (spaceAdminRole != null) {
            roleService.assignToUser(
                adminUserId,
                spaceAdminRole.internalId ?: throw IllegalStateException("space_admin 内部角色ID为空"),
                adminUserId,
                spaceId
            )
            logger.info("角色分配成功: space_admin, roleId={}", spaceAdminRole.id)
        } else {
            logger.warn("space_admin 角色未找到，跳过分配")
        }
    }

    // ========== 私有方法 ==========

    private fun createSystemTenant(systemName: String?): TenantResp {
        val existing = tenantService.getTenantByCode("system")
        if (existing != null) {
            logger.info("系统租户已存在，跳过创建")
            return existing
        }

        val createReq = TenantCreateReq(
            code = "system",
            name = systemName ?: "UIAM System",
            status = 1,
            type = "SYSTEM",  // 关键：系统租户必须指定为 SYSTEM 类型
            quotaUsers = -1,
            quotaSpaces = -1
        )

        return tenantService.createTenant(createReq)
    }

    private fun getSuperAdminRole(tenantId: Long): RoleResp {
        // 优先从系统元数据（tenant_id=0）查找角色，Liquibase 创建的角色存储在 tenant_id=0
        val existing = roleService.getByCode(0L, SpecialRoleEnum.SYSTEM_ADMIN.code)
            ?: roleService.getByCode(tenantId, SpecialRoleEnum.SYSTEM_ADMIN.code)

        if (existing != null) {
            logger.info("系统管理员角色已存在: roleId={}", existing.id)
            return existing
        }

        // 角色不存在，动态创建（首次初始化）
        logger.info("系统管理员角色不存在，动态创建: tenantId=$tenantId")

        return roleService.create(
            CreateRoleReq(
                tenantId = tenantId,
                code = SpecialRoleEnum.SYSTEM_ADMIN.code,
                name = SpecialRoleEnum.SYSTEM_ADMIN.displayName,
                description = SpecialRoleEnum.SYSTEM_ADMIN.description,
                type = "builtin",
                dataScope = DataScopeEnum.ALL,
                isDefault = false,
                allPermissionsScope = "system"
            )
        )
    }

    private fun createAdminUser(
        tenant: TenantResp,
        request: SystemInitReq,
        spaceId: Long
    ): UserResp {
        val tenantId = tenant.internalId ?: throw IllegalStateException("租户内部ID为空")

        // 1. 检查是否已有成员（通过邮箱或用户名）
        val existingMembership = membershipInternalService.getByTenantAndEmail(tenantId, request.adminEmail)
            ?: membershipInternalService.getByIdentifierInTenant(tenantId, request.adminUsername)

        if (existingMembership != null) {
            logger.info("管理员成员关系已存在，跳过创建: membershipId={}", existingMembership.id)
            return UserResp(
                id = existingMembership.uuid,
                internalId = existingMembership.id,
                tenantId = tenant.id,
                internalTenantId = existingMembership.tenantId,
                username = existingMembership.username,
                nickname = existingMembership.displayName,
                email = existingMembership.email,
                mobile = existingMembership.phone,
                avatar = existingMembership.avatarUrl,
                status = existingMembership.status
            )
        }

        // 2. 创建成员（会关联或创建同租户 Identity）
        val membership = membershipInternalService.createWithProfile(
            tenantId = tenantId,
            spaceId = spaceId,
            username = request.adminUsername,
            email = request.adminEmail,
            displayName = request.adminName ?: request.adminUsername,
            memberType = MembershipEntity.MEMBER_TYPE_ADMIN
        )
        logger.info("管理员成员创建成功: membershipId={}", membership.id)

        val membershipId = membership.id ?: throw IllegalStateException("成员创建失败，ID为空")

        // 3. 创建密码凭证（绑定到 membership，scope=TENANT）
        val credential = credentialBaseService.createPasswordCredentialForMembership(
            membershipId = membershipId,
            tenantId = tenantId,
            identifier = request.adminUsername,
            password = request.adminPassword
        )
        logger.info("管理员密码凭证创建成功: credentialId={}", credential.id)

        // 4. 返回 UserResp
        return UserResp(
            id = membership.uuid,
            internalId = membership.id,
            tenantId = tenant.id,
            internalTenantId = membership.tenantId,
            username = membership.username,
            nickname = membership.displayName,
            email = membership.email,
            mobile = membership.phone,
            avatar = membership.avatarUrl,
            status = membership.status
        )
    }

    private fun updateSpaceOwner(spaceId: Long, ownerId: Long) {
        val spaceEntity = spaceRepository.findSpaceById(spaceId)
        if (spaceEntity != null) {
            spaceEntity.ownerId = ownerId
            spaceEntity.updatedAt = LocalDateTime.now()
            spaceRepository.updateSpace(spaceEntity)
            logger.info("空间所有者更新成功: spaceId={}, leaderId={}", spaceId, ownerId)
        }
    }

    private fun createDefaultSpace(tenant: TenantResp, ownerId: Long): SpaceResp {
        // 设置租户上下文（包括 ID 和 Code），以便 spaceService.createSpace() 可以获取租户信息
        val tenantIdLong = tenant.internalId ?: throw IllegalStateException("租户内部ID为空")
        RequestContext.setTenantId(tenantIdLong)
        RequestContext.setTenantCode(tenant.code ?: "")

        try {
            val existing = spaceService.getByCode(tenantIdLong, "default")
            if (existing != null) {
                logger.info("默认空间已存在，跳过创建: spaceUuid={}, spaceId={}", existing.id, existing.internalId)
                return existing
            }

            val createReq = SpaceCreateReq(
                code = "default",
                name = "默认空间",
                description = "系统默认空间",
                mode = "eiam", // 使用 EIAM 模式
                protection = "SYSTEM", // 系统内置空间，不可删除
                tier = "system" // 系统级空间
            )

            return spaceService.createSpace(createReq)
        } finally {
            // 清理租户上下文
            RequestContext.clear()
        }
    }

    private fun createDefaultOrganization(tenantUuid: String): OrganizationResp {
        val createReq = CreateOrgReq(
            tenantId = tenantUuid,
            name = "默认组织",
            code = "default",
            type = OrganizationTypeEnum.DEPARTMENT,
            parentId = null,
            description = "系统默认组织",
            leaderId = null
        )

        return try {
            organizationService.create(createReq)
        } catch (e: Exception) {
            // 如果组织已存在（唯一键冲突），查询并返回
            val tenantInternalId = tenantService.getTenantByUuid(tenantUuid)?.internalId
                ?: throw IllegalStateException("租户不存在: $tenantUuid")
            logger.info("默认组织可能已存在，尝试查询: tenantUuid={}", tenantUuid)
            try {
                val org = organizationService.getByCode(tenantInternalId, "default")
                if (org != null) {
                    return org
                }
            } catch (queryException: Exception) {
                logger.warn("查询组织失败: {}", queryException.message)
            }
            throw IllegalStateException("无法创建或获取默认组织", e)
        }
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    private fun addUserToOrganization(userId: Long, orgId: Long, spaceId: Long = 0L, isPrimary: Boolean = false) {
        try {
            organizationService.addMember(orgId, userId, spaceId)
            logger.info("用户已关联到组织: userId={}, orgId={}", userId, orgId)
        } catch (e: Exception) {
            logger.warn("关联用户到组织失败（可能已关联）: userId={}, orgId={}, error={}", userId, orgId, e.message)
        }

        if (isPrimary) {
            // TODO: 新版本组织服务尚未包含 setPrimaryOrganization，暂留 TODO
            logger.info("TODO: 设置主组织功能待实现: userId={}, orgId={}", userId, orgId)
        }
    }

    private fun createSystemConfigs(
        tenantId: Long,
        adminUserId: Long,
        superAdminRoleId: Long,
        initializedAt: OffsetDateTime
    ) {
        // 配置初始化状态
        tenantConfigService.set(
            tenantId = tenantId,
            key = CONFIG_SYSTEM_INITIALIZED,
            value = "true",
            dataType = TenantConfigEntity.TYPE_BOOLEAN,
            operatorId = null
        )

        // 配置初始化时间
        tenantConfigService.set(
            tenantId = tenantId,
            key = CONFIG_INIT_TIME,
            value = initializedAt.toString(),
            dataType = TenantConfigEntity.TYPE_STRING,
            operatorId = null
        )

        // 配置超级管理员用户ID
        tenantConfigService.set(
            tenantId = tenantId,
            key = CONFIG_SUPER_ADMIN_USER_ID,
            value = adminUserId.toString(),
            dataType = TenantConfigEntity.TYPE_STRING,
            operatorId = null
        )

        // 配置超级管理员角色ID
        tenantConfigService.set(
            tenantId = tenantId,
            key = CONFIG_SUPER_ADMIN_ROLE_ID,
            value = superAdminRoleId.toString(),
            dataType = TenantConfigEntity.TYPE_STRING,
            operatorId = null
        )

        // 配置系统版本
        tenantConfigService.set(
            tenantId = tenantId,
            key = CONFIG_SYSTEM_VERSION,
            value = SYSTEM_VERSION,
            dataType = TenantConfigEntity.TYPE_STRING,
            operatorId = null
        )

        logger.info("系统配置创建完成，共 5 个配置项")
    }

    private fun createLoginClient(tenant: TenantResp) {
        logger.info("========== 开始创建 OAuth2 登录客户端 ==========")

        try {
            val tenantId = tenant.internalId ?: throw IllegalStateException("租户内部ID为空")
            logger.info("租户ID: {}", tenantId)

            // 检查是否已存在（通过 client_id 查找）
            logger.info("步骤 1: 查询现有应用...")
            val (records, total) = applicationService.listApplications(tenantId.toString(), 1, 100)
            logger.info("查询到现有应用数量: {}", records.size)

            val tenantCode = tenant.code ?: "system"
            val loginClientId = "${tenantCode}-login-client"
            logger.info("目标客户端ID: {}", loginClientId)

            // 先检查是否已存在（按 client_id 或 name）
            val existingClient = records.find {
                it.clientId == loginClientId || it.name == "UIAM Login Client"
            }

            if (existingClient != null) {
                logger.info("OAuth2 登录客户端已存在: name={}, clientId={}", existingClient.name, existingClient.clientId)
                return
            }

            logger.info("步骤 2: 准备创建 login-client...")

            // 创建 login-client（明确指定所有必要字段）
            val createReq = ApplicationCreateReq(
                code = loginClientId,           // ✅ 明确指定 code (对应 client_id)
                name = "UIAM Login Client",         // ✅ 明确指定 name
                description = "系统内置登录客户端，用于用户名密码登录",
                appType = "WEB",               // ✅ 明确指定 app_type
                redirectUris = listOf("http://localhost:3000/callback"),  // ✅ 重定向URI列表（必需）
                grantTypes = listOf("password", "authorization_code", "refresh_token"),  // ✅ 授权类型列表（必需）
                scopes = listOf("openid", "profile", "email"),  // ✅ 授权范围列表（必需）
                tokenEndpointAuthMethod = "client_secret_basic",  // ✅ 客户端认证方法
                isDefaultLogin = true,  // ✅ 是否为默认登录应用
                logoUrl = null,  // ✅ Logo URL（可选）
                homeUrl = null,  // ✅ 主页 URL（可选）
                privacyUrl = null,  // ✅ 隐私政策 URL（可选）
                termsUrl = null,  // ✅ 服务条款 URL（可选）
                defaultSpaceCode = "default",
                isCrossTenant = (tenantCode == "system")
            )

            logger.info("步骤 3: 调用 applicationService.createApplication...")
            val application = applicationService.createApplication(tenantId.toString(), createReq)
            logger.info("✅ OAuth2 登录客户端创建成功: applicationId={}, clientId={}, name={}",
                application.id, application.clientId, application.name)

            // 注意：密钥对由 ApplicationKeyGenerationListener 自动生成（通过 ApplicationCreatedEvent 事件）
            // 无需手动调用 generateKeyPair，避免重复生成

            logger.info("========== OAuth2 登录客户端创建完成 ==========")
        } catch (e: Exception) {
            logger.error("❌ 创建 OAuth2 登录客户端失败: {} - {}", e.message, e.javaClass.simpleName)
            logger.error("异常堆栈: ", e)
            throw e // 重新抛出异常，让调用者知道失败
        }
    }

    private fun isDevEnvironment(): Boolean {
        val env = System.getProperty("spring.profiles.active", "")
        return env.contains("dev") || env.contains("local") || env.isEmpty()
    }

}
