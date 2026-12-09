package net.uiam.server.service

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.Mockito
import net.uiam.authn.domain.resp.ApplicationResp
import net.uiam.authn.service.IApplicationAdminService
import net.uiam.authn.service.ICredentialBaseService
import net.uiam.authn.tracker.RedisLoginAttemptTracker
import net.uiam.authz.domain.resp.RoleResp
import net.uiam.authz.service.IRoleService
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.entity.TenantConfigEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.resp.SpaceResp
import net.uiam.core.domain.resp.TenantConfigResp
import net.uiam.core.domain.resp.TenantResp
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
import tech.zhenbei.unilibs.rest.problem.ProblemException
import java.time.OffsetDateTime

/**
 * SystemInitService 失败分支契约（R18 wave2 换接）：
 *
 * - 重复初始化（已初始化 + force=false）调用方可触发 → problem+json
 *   `resource_already_exists`（409），不再裸 IllegalStateException 落 500；
 * - 非开发环境重置 → `operation_not_allowed`（400）；
 * - force=true / 开发环境放行路径行为不变（回归覆盖）；
 * - 服务端数据完整性不变量（internalId 为空等）保持裸异常，属内部缺陷非请求可触发。
 */
class SystemInitServiceTest {

    private val tenantService = Mockito.mock(ITenantService::class.java)
    private val spaceService = Mockito.mock(ISpaceService::class.java)
    private val roleService = Mockito.mock(IRoleService::class.java)
    private val organizationService = Mockito.mock(IOrganizationService::class.java)
    private val tenantConfigService = Mockito.mock(ITenantConfigService::class.java)
    private val spaceRepository = Mockito.mock(SpaceRepository::class.java)
    private val applicationService = Mockito.mock(IApplicationAdminService::class.java)
    private val tenantSettingsService = Mockito.mock(ITenantSettingsService::class.java)
    private val membershipInternalService = Mockito.mock(IMembershipInternalService::class.java)
    private val credentialBaseService = Mockito.mock(ICredentialBaseService::class.java)
    private val redisLoginAttemptTracker = Mockito.mock(RedisLoginAttemptTracker::class.java)

    private val service = SystemInitService(
        tenantService = tenantService,
        spaceService = spaceService,
        roleService = roleService,
        organizationService = organizationService,
        tenantConfigService = tenantConfigService,
        spaceRepository = spaceRepository,
        applicationService = applicationService,
        tenantSettingsService = tenantSettingsService,
        membershipInternalService = membershipInternalService,
        credentialBaseService = credentialBaseService,
        redisLoginAttemptTracker = redisLoginAttemptTracker,
    )

    private fun initializedSystemTenant(): TenantResp = TenantResp(
        id = "01980000-0000-7000-8000-000000000001",
        internalId = 1L,
        code = "system",
        name = "UIAM System",
    )

    private fun systemAdminRole(): RoleResp = RoleResp(
        id = "01980000-0000-7000-8000-0000000000aa",
        internalId = 10L,
        tenantId = null,
        name = "系统管理员",
        code = "system_admin",
        type = "builtin",
        status = 1,
        sort = 0,
        allPermissionsScope = "system",
        isDefault = false,
        description = "系统管理员",
        remark = null,
        createdAt = OffsetDateTime.now(),
    )

    private fun defaultSpace(): SpaceResp = SpaceResp(
        id = "01980000-0000-7000-8000-0000000000bb",
        internalId = 20L,
        code = "default",
        name = "默认空间",
        tenantId = "01980000-0000-7000-8000-000000000001",
        description = "系统默认空间",
        status = 1,
        createdAt = "2026-01-01T00:00:00Z",
        updatedAt = "2026-01-01T00:00:00Z",
    )

    private fun defaultOrg(): OrganizationResp = OrganizationResp(
        id = "01980000-0000-7000-8000-0000000000cc",
        tenantId = "01980000-0000-7000-8000-000000000001",
        parentId = null,
        type = OrganizationTypeEnum.DEPARTMENT,
        code = "default",
        name = "默认组织",
        description = "系统默认组织",
        leaderId = null,
        parentPath = null,
        treePath = null,
        path = null,
        level = 1,
        sortOrder = 0,
        status = 1,
        quotaMaxUsers = null,
        quotaMaxDepts = null,
        createdAt = OffsetDateTime.now(),
        updatedAt = OffsetDateTime.now(),
    )

    private fun existingMembership(): MembershipEntity = MembershipEntity(
        id = 30L,
        uuid = "01980000-0000-7000-8000-0000000000dd",
        tenantId = 1L,
        username = "admin",
        email = "admin@example.com",
        displayName = "admin",
        status = 1,
    )

    private fun stubInitializedFlag() {
        Mockito.`when`(tenantService.getTenantByCode("system")).thenReturn(initializedSystemTenant())
        Mockito.`when`(tenantConfigService.getEntity(1L, SystemInitService.CONFIG_SYSTEM_INITIALIZED))
            .thenReturn(TenantConfigResp(value = "true"))
    }

    /** initializeSystem 越过守卫后的全链路桩（已初始化租户 + 角色已存在 + 空间已存在 + 成员已存在 + 登录客户端已存在） */
    private fun stubHappyPathPastGuard() {
        stubInitializedFlag()
        Mockito.`when`(roleService.getByCode(0L, "system_admin")).thenReturn(systemAdminRole())
        Mockito.`when`(spaceService.getByCode(1L, "default")).thenReturn(defaultSpace())
        Mockito.`when`(membershipInternalService.getByTenantAndEmail(1L, "admin@example.com"))
            .thenReturn(existingMembership())
        // 具体实参匹配（规则表 Mockito 坑：非空 Kotlin 形参不用 any(Class)）——
        // CreateOrgReq 是 data class，与服务内构造逐字段相等
        Mockito.`when`(
            organizationService.create(
                CreateOrgReq(
                    tenantId = "01980000-0000-7000-8000-000000000001",
                    parentId = null,
                    type = OrganizationTypeEnum.DEPARTMENT,
                    code = "default",
                    name = "默认组织",
                    description = "系统默认组织",
                    leaderId = null,
                )
            )
        ).thenReturn(defaultOrg())
        // 命中已存在登录客户端分支，短路 createApplication
        Mockito.`when`(applicationService.listApplications("1", 1, 100))
            .thenReturn(Pair(listOf(existingLoginClient()), 0L))
    }

    private fun existingLoginClient(): ApplicationResp = ApplicationResp(
        id = "01980000-0000-7000-8000-0000000000ee",
        code = "system-login-client",
        name = "UIAM Login Client",
        description = "系统内置登录客户端",
        appType = "WEB",
        protocol = "oidc",
        clientId = "system-login-client",
        redirectUris = listOf("http://localhost:3000/callback"),
        grantTypes = listOf("password", "authorization_code", "refresh_token"),
        scopes = listOf("openid", "profile", "email"),
        tokenEndpointAuthMethod = "client_secret_basic",
        status = "1",
        logoUrl = null,
        homeUrl = null,
        privacyUrl = null,
        termsUrl = null,
        approvalNotes = null,
        createdAt = OffsetDateTime.now(),
        updatedAt = OffsetDateTime.now(),
    )

    private fun initReq(force: Boolean = false) = SystemInitReq(
        adminUsername = "admin",
        adminPassword = "admin-password-123",
        adminEmail = "admin@example.com",
        force = force,
    )

    private fun withProfilesProperty(value: String, block: () -> Unit) {
        val previous = System.getProperty("spring.profiles.active")
        System.setProperty("spring.profiles.active", value)
        try {
            block()
        } finally {
            if (previous == null) {
                System.clearProperty("spring.profiles.active")
            } else {
                System.setProperty("spring.profiles.active", previous)
            }
        }
    }

    @Test
    fun `已初始化且未 force 时重复初始化返回 409 业务码`() {
        stubInitializedFlag()

        val e = assertThrows<ProblemException> { service.initializeSystem(initReq(force = false)) }

        assertEquals(ErrorCodeEnum.RESOURCE_ALREADY_EXISTS.problemCode, e.code)
        assertEquals("系统已经初始化，不能重复初始化", e.detail)
        Mockito.verifyNoInteractions(roleService, membershipInternalService, credentialBaseService)
    }

    @Test
    fun `force 为 true 时跳过已初始化守卫完成初始化流程`() {
        stubHappyPathPastGuard()

        val resp: SystemInitResp = service.initializeSystem(initReq(force = true))

        assertNotNull(resp)
        // adminUserId 取自已存在成员的内部 id（30L）：角色分配 = (30, 10, 30, 20)
        Mockito.verify(roleService).assignToUser(30L, 10L, 30L, 20L)
        Mockito.verify(tenantSettingsService).initTenantSettings(1L, maxUsers = -1, maxSpaces = -1)
    }

    @Test
    fun `非开发环境重置返回 operation_not_allowed`() {
        withProfilesProperty("prod") {
            val e = assertThrows<ProblemException> { service.resetSystemInitialization(initReq()) }

            assertEquals(ErrorCodeEnum.OPERATION_NOT_ALLOWED.problemCode, e.code)
            assertEquals("仅开发环境允许重置系统初始化", e.detail)
        }
        Mockito.verifyNoInteractions(tenantConfigService)
    }

    @Test
    fun `开发环境重置放行并清除初始化标记后重跑初始化`() {
        stubHappyPathPastGuard()

        withProfilesProperty("dev") {
            service.resetSystemInitialization(initReq(force = true))
        }

        // 全具体实参（规则表 Mockito 坑：eq()/any() 对非空 Kotlin 形参会因平台类型判空 NPE）
        Mockito.verify(tenantConfigService).set(
            tenantId = 1L,
            key = SystemInitService.CONFIG_SYSTEM_INITIALIZED,
            value = "false",
            dataType = TenantConfigEntity.TYPE_BOOLEAN,
            operatorId = null,
        )
    }

    @Test
    fun `createLoginClient 为 system 租户开启 isCrossTenant 并设置 defaultSpaceCode=default`() {
        stubInitializedFlag()
        Mockito.`when`(roleService.getByCode(0L, "system_admin")).thenReturn(systemAdminRole())
        Mockito.`when`(spaceService.getByCode(1L, "default")).thenReturn(defaultSpace())
        Mockito.`when`(membershipInternalService.getByTenantAndEmail(1L, "admin@example.com"))
            .thenReturn(existingMembership())
        Mockito.`when`(
            organizationService.create(
                CreateOrgReq(
                    tenantId = "01980000-0000-7000-8000-000000000001",
                    parentId = null,
                    type = OrganizationTypeEnum.DEPARTMENT,
                    code = "default",
                    name = "默认组织",
                    description = "系统默认组织",
                    leaderId = null,
                )
            )
        ).thenReturn(defaultOrg())
        Mockito.`when`(applicationService.listApplications("1", 1, 100))
            .thenReturn(Pair(emptyList(), 0L))

        val capturedReqs = mutableListOf<net.uiam.authn.domain.req.ApplicationCreateReq>()
        Mockito.`when`(
            applicationService.createApplication(
                Mockito.eq("1") ?: "1",
                Mockito.any(net.uiam.authn.domain.req.ApplicationCreateReq::class.java)
                    ?: net.uiam.authn.domain.req.ApplicationCreateReq(
                        code = "x", name = "x", description = null, appType = "WEB",
                        logoUrl = null, homeUrl = null, privacyUrl = null, termsUrl = null
                    )
            )
        ).thenAnswer { inv ->
            capturedReqs += inv.getArgument<net.uiam.authn.domain.req.ApplicationCreateReq>(1)
            net.uiam.authn.domain.resp.ApplicationSecretResp(
                id = "01980000-0000-7000-8000-0000000000ee",
                clientId = "system-login-client",
                name = "UIAM Login Client",
                clientSecret = "cs-test",
                secretExposedAt = OffsetDateTime.now()
            )
        }

        service.initializeSystem(initReq(force = true))

        assertEquals(1, capturedReqs.size)
        val req = capturedReqs.single()
        assertEquals("system-login-client", req.code)
        assertEquals("default", req.defaultSpaceCode)
        assertEquals(true, req.isCrossTenant)
    }
}
