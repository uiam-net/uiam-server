package net.uiam.server.service

import tools.jackson.databind.ObjectMapper
import tools.jackson.databind.json.JsonMapper
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.Mockito.`when`
import org.mockito.Mockito.any
import org.mockito.Mockito.anyInt
import org.mockito.Mockito.anyLong
import org.mockito.Mockito.anyString
import org.mockito.Mockito.doAnswer
import org.mockito.Mockito.doReturn
import org.mockito.Mockito.eq
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.times
import org.mockito.Mockito.verify
import net.uiam.authn.domain.entity.ApplicationEntity
import net.uiam.authn.domain.req.ApplicationCreateReq
import net.uiam.authn.domain.resp.ApplicationSecretResp
import net.uiam.authn.repository.ApplicationRepository
import net.uiam.authn.service.IApplicationAdminService
import net.uiam.authn.service.IApplicationSpaceService
import net.uiam.authn.service.ICredentialBaseService
import net.uiam.authz.domain.req.CreateRoleReq
import net.uiam.authz.domain.req.PermissionCreateReq
import net.uiam.authz.domain.resp.PermissionBatchImportResp
import net.uiam.authz.domain.enums.DataScopeEnum
import net.uiam.authz.domain.resp.RoleResp
import net.uiam.authz.service.IRoleService
import net.uiam.authz.service.ITenantPermissionService
import net.uiam.connector.core.service.ConnectorConfigService
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.entity.SpaceEntity
import net.uiam.core.domain.req.SpaceCreateReq
import net.uiam.core.domain.req.TenantCreateReq
import net.uiam.core.domain.resp.SpaceResp
import net.uiam.core.domain.resp.TenantResp
import net.uiam.core.repository.SpaceRepository
import net.uiam.core.service.identity.IMembershipInternalService
import net.uiam.core.service.system.ITenantService
import net.uiam.core.service.tenant.ITenantSettingsService
import net.uiam.core.service.user.ISpaceService
import net.uiam.server.domain.req.TenantProvisionReq
import tech.zhenbei.unilibs.rest.problem.ProblemException
import java.time.OffsetDateTime

/**
 * 企业开通编排核心测试（spec 2026-09-07 Task 4：tenant + spaces + admin + settings）。
 *
 * 幂等键 = tenant.code：同 code 重调逐节返回 EXISTED；管理员按
 * getByIdentifierInTenant 查重不重复建号；mode=LATER 跳过管理员。
 *
 * 注：`any() ?: dummy` 是本仓库 Kotlin+Mockito 的既定写法
 * （见 TenantExpirationJobTest）——any() 注册匹配器后返回 null，
 * Elvis 既满足编译期非空检查又不影响匹配器生效。
 * never() 校验一律用全匹配器（与 createTenant 同款），断言"从未以任何参数调用"；
 * stub 侧 createWithProfile 因 4 个可空 String? 参数用 doReturn+原始值，避免
 * Kotlin 对 Java 泛型返回值插入的非空检查误伤。
 */
class TenantProvisioningServiceTest {

    private val tenantService = mock(ITenantService::class.java)
    private val spaceService = mock(ISpaceService::class.java)
    private val membershipInternalService = mock(IMembershipInternalService::class.java)
    private val credentialBaseService = mock(ICredentialBaseService::class.java)
    private val roleService = mock(IRoleService::class.java)
    private val tenantSettingsService = mock(ITenantSettingsService::class.java)
    private val applicationAdminService = mock(IApplicationAdminService::class.java)
    private val applicationSpaceService = mock(IApplicationSpaceService::class.java)
    private val permissionService = mock(ITenantPermissionService::class.java)
    private val connectorConfigService = mock(ConnectorConfigService::class.java)
    private val spaceRepository = mock(SpaceRepository::class.java)
    private val applicationRepository = mock(ApplicationRepository::class.java)

    private lateinit var service: TenantProvisioningService

    @BeforeEach
    fun setUp() {
        service = TenantProvisioningService(
            tenantService,
            spaceService,
            membershipInternalService,
            credentialBaseService,
            roleService,
            tenantSettingsService,
            applicationAdminService,
            applicationSpaceService,
            permissionService,
            connectorConfigService,
            spaceRepository,
            JsonMapper.builder().findAndAddModules().build(),
            applicationRepository
        )
    }

    @AfterEach
    fun tearDown() = RequestContext.clear()

    private fun tenantResp() = TenantResp(
        id = "tenant-uuid-1", code = "crm-40101", name = "测试企业"
    ).apply { internalId = 9001L }

    private fun spaceResp(code: String, spaceId: Long) = SpaceResp(
        id = "space-uuid-$code",
        internalId = spaceId,
        code = code,
        name = "$code 空间",
        tenantId = "tenant-uuid-1",
        description = null,
        status = 1,
        createdAt = "2026-09-07T00:00:00Z",
        updatedAt = "2026-09-07T00:00:00Z"
    )

    private fun adminMembership() = MembershipEntity(
        id = 7001L, uuid = "membership-uuid-1", username = "admin"
    )

    private fun spaceEntity(id: Long, code: String) = SpaceEntity(id = id, code = code)

    private fun tenantAdminRole() = RoleResp(
        id = "role-uuid-1",
        internalId = 200001L,
        tenantId = null,
        internalTenantId = 0L,
        name = "租户管理员",
        code = "tenant_admin",
        type = "BUILTIN",
        status = 1,
        sort = 0,
        dataScope = DataScopeEnum.ALL,
        dataScopeOrgIds = null,
        isDefault = false,
        description = null,
        remark = null,
        createdAt = OffsetDateTime.now()
    )

    private fun fullReq() = TenantProvisionReq(
        code = "crm-40101", name = "测试企业",
        admin = TenantProvisionReq.AdminSpec(mode = "NEW", username = "admin", password = "Passw0rd!x", email = "a@b.c")
    )

    @Test
    fun `provision creates tenant spaces admin and settings in order`() {
        `when`(tenantService.getTenantByCode("crm-40101")).thenReturn(null)
        `when`(
            tenantService.createTenant(any() ?: TenantCreateReq(code = "", name = ""))
        ).thenReturn(tenantResp())
        `when`(spaceService.getByCode(9001L, "staff")).thenReturn(null)
        `when`(spaceService.getByCode(9001L, "portal")).thenReturn(null)
        `when`(
            spaceService.createSpace(any() ?: SpaceCreateReq(code = "", name = ""))
        )
            .thenReturn(spaceResp("staff", 8001L))
            .thenReturn(spaceResp("portal", 8002L))
        doReturn(adminMembership()).`when`(membershipInternalService).createWithProfile(
            9001L, 8001L, "admin", "a@b.c", null, null, "ADMIN", null
        )
        `when`(roleService.getByCode(0L, "tenant_admin")).thenReturn(tenantAdminRole())
        // 评审 fix 2（spec A3）：owner 标记必须覆盖全部开通空间——两个空间都要能被查出并回写
        `when`(spaceRepository.findSpaceById(8001L)).thenReturn(spaceEntity(8001L, "staff"))
        `when`(spaceRepository.findSpaceById(8002L)).thenReturn(spaceEntity(8002L, "portal"))

        val resp = service.provision(fullReq())

        assertEquals("CREATED", resp.tenant.status)
        assertEquals(listOf("staff", "portal"), resp.spaces.map { it.code })
        assertEquals("CREATED", resp.admin?.status)
        assertEquals("membership-uuid-1", resp.admin?.membershipUuid)
        verify(credentialBaseService).createPasswordCredentialForMembership(7001L, 9001L, "admin", "Passw0rd!x")
        verify(roleService).assignToUser(7001L, 200001L, 7001L, null)
        verify(tenantSettingsService).initTenantSettings(9001L, -1, -1)
        // 管理员创建成功后，staff 与 portal 两个空间的 owner_id 均置管理员（7001）
        val ownerCaptor = ArgumentCaptor.forClass(SpaceEntity::class.java)
        verify(spaceRepository, times(2)).updateSpace(ownerCaptor.capture() ?: spaceEntity(0L, ""))
        assertEquals(setOf("staff", "portal"), ownerCaptor.allValues.mapNotNull { it.code }.toSet())
        assertTrue(ownerCaptor.allValues.all { it.ownerId == 7001L })
    }

    @Test
    fun `re-provision same code is idempotent`() {
        `when`(tenantService.getTenantByCode("crm-40101")).thenReturn(tenantResp())
        `when`(spaceService.getByCode(9001L, "staff")).thenReturn(spaceResp("staff", 8001L))
        `when`(spaceService.getByCode(9001L, "portal")).thenReturn(spaceResp("portal", 8002L))
        `when`(membershipInternalService.getByIdentifierInTenant(9001L, "admin")).thenReturn(adminMembership())

        val resp = service.provision(fullReq())

        assertEquals("EXISTED", resp.tenant.status)
        assertEquals(listOf("EXISTED", "EXISTED"), resp.spaces.map { it.status })
        assertEquals("EXISTED", resp.admin?.status)
        verify(tenantService, never()).createTenant(any() ?: TenantCreateReq(code = "", name = ""))
        verify(membershipInternalService, never()).createWithProfile(
            any() ?: 0L, any() ?: 0L, any() ?: "", any(), any(), any(), any() ?: "", any()
        )
        // 评审 fix 1：EXISTED 重调不得重置 tenant_settings（全匹配器断言"从未以任何参数调用"）
        verify(tenantSettingsService, never()).initTenantSettings(anyLong(), anyInt(), anyInt())
    }

    // ================================ 补绑管理员：bindAdmin（评审 fix 7） ================================

    private fun newAdminSpec() = TenantProvisionReq.AdminSpec(
        mode = "NEW", username = "admin", password = "Passw0rd!x", email = "a@b.c"
    )

    @Test
    fun `bindAdmin fails when tenant uuid is unknown`() {
        `when`(tenantService.getTenantByUuid("tenant-missing")).thenReturn(null)

        assertThrows(ProblemException::class.java) {
            service.bindAdmin("tenant-missing", newAdminSpec())
        }
        verify(membershipInternalService, never()).createWithProfile(
            any() ?: 0L, any() ?: 0L, any() ?: "", any(), any(), any(), any() ?: "", any()
        )
    }

    @Test
    fun `bindAdmin fails when neither staff nor portal space exists`() {
        `when`(tenantService.getTenantByUuid("tenant-uuid-1")).thenReturn(tenantResp())
        `when`(spaceService.getByCode(9001L, "staff")).thenReturn(null)
        `when`(spaceService.getByCode(9001L, "portal")).thenReturn(null)

        assertThrows(ProblemException::class.java) {
            service.bindAdmin("tenant-uuid-1", newAdminSpec())
        }
        verify(membershipInternalService, never()).createWithProfile(
            any() ?: 0L, any() ?: 0L, any() ?: "", any(), any(), any(), any() ?: "", any()
        )
    }

    @Test
    fun `bindAdmin falls back to portal when staff space is missing`() {
        `when`(tenantService.getTenantByUuid("tenant-uuid-1")).thenReturn(tenantResp())
        `when`(spaceService.getByCode(9001L, "staff")).thenReturn(null)
        `when`(spaceService.getByCode(9001L, "portal")).thenReturn(spaceResp("portal", 8002L))
        `when`(membershipInternalService.getByIdentifierInTenant(9001L, "admin")).thenReturn(null)
        doReturn(adminMembership()).`when`(membershipInternalService).createWithProfile(
            9001L, 8002L, "admin", "a@b.c", null, null, "ADMIN", null
        )
        `when`(roleService.getByCode(0L, "tenant_admin")).thenReturn(tenantAdminRole())

        val resp = service.bindAdmin("tenant-uuid-1", newAdminSpec())

        assertEquals("CREATED", resp.status)
        assertEquals("membership-uuid-1", resp.membershipUuid)
        verify(roleService).assignToUser(7001L, 200001L, 7001L, null)
    }

    @Test
    fun `admin LATER skips membership creation and existing admin is not duplicated`() {
        val req = fullReq().copy(admin = TenantProvisionReq.AdminSpec(mode = "LATER"))
        `when`(tenantService.getTenantByCode("crm-40101")).thenReturn(null)
        `when`(
            tenantService.createTenant(any() ?: TenantCreateReq(code = "", name = ""))
        ).thenReturn(tenantResp())
        `when`(spaceService.getByCode(9001L, "staff")).thenReturn(null)
        `when`(spaceService.getByCode(9001L, "portal")).thenReturn(null)
        `when`(
            spaceService.createSpace(any() ?: SpaceCreateReq(code = "", name = ""))
        ).thenReturn(spaceResp("staff", 8001L))

        val resp = service.provision(req)

        assertEquals(null, resp.admin)
        verify(membershipInternalService, never()).createWithProfile(
            any() ?: 0L, any() ?: 0L, any() ?: "", any(), any(), any(), any() ?: "", any()
        )
    }

    /** Task 5 角色模板节：create 返回带 internalId 的角色（assignPermissions 用内部 ID） */
    private fun createdRole() = RoleResp(
        id = "role-uuid-9",
        internalId = 3001L,
        tenantId = "tenant-uuid-1",
        name = "销售",
        code = "acme-sales",
        type = "CUSTOM",
        status = 1,
        sort = 0,
        dataScope = DataScopeEnum.ALL,
        dataScopeOrgIds = null,
        isDefault = false,
        description = null,
        remark = null,
        createdAt = OffsetDateTime.now()
    )

    private fun stubTenantAndSpaces() {
        `when`(tenantService.getTenantByCode("crm-40101")).thenReturn(null)
        `when`(
            tenantService.createTenant(any() ?: TenantCreateReq(code = "", name = ""))
        ).thenReturn(tenantResp())
        `when`(spaceService.getByCode(9001L, "staff")).thenReturn(null)
        `when`(spaceService.getByCode(9001L, "portal")).thenReturn(null)
        `when`(
            spaceService.createSpace(any() ?: SpaceCreateReq(code = "", name = ""))
        ).thenReturn(spaceResp("staff", 8001L))
    }

    @Test
    fun `roles are created with permissions resolved from import result`() {
        RequestContext.setUserId(7001L)
        stubTenantAndSpaces()
        `when`(
            permissionService.batchImportPermissions(any() ?: emptyList<PermissionCreateReq>())
        ).thenReturn(
            PermissionBatchImportResp(
                total = 2, created = 2, existed = 0, failed = 0,
                items = listOf(
                    PermissionBatchImportResp.Item("acme:order:create", "CREATED", "perm-uuid-1", null),
                    PermissionBatchImportResp.Item("acme:order:view", "CREATED", "perm-uuid-2", null)
                )
            )
        )
        `when`(roleService.getByCode(9001L, "acme-sales")).thenReturn(null)
        `when`(
            roleService.create(any() ?: CreateRoleReq(tenantId = 0L, name = "", code = ""))
        ).thenReturn(createdRole())

        val req = fullReq().copy(
            admin = TenantProvisionReq.AdminSpec(mode = "LATER"),
            permissions = listOf(
                TenantProvisionReq.PermissionSpec("acme:order:create", "创建订单"),
                TenantProvisionReq.PermissionSpec("acme:order:view", "查看订单")
            ),
            roles = listOf(TenantProvisionReq.RoleSpec("acme-sales", "销售", null, listOf("acme:order:create")))
        )
        val resp = service.provision(req)

        assertEquals(listOf("CREATED", "CREATED"), resp.permissions.map { it.status })
        assertEquals("CREATED", resp.roles.single().status)
        verify(roleService).assignPermissions(3001L, listOf("perm-uuid-1"), 7001L)
    }

    @Test
    fun `role referencing unregistered permission code fails whole provision`() {
        stubTenantAndSpaces()
        // batchImportPermissions 对空集返回空 items（角色引用的 code 导入后仍拿不到 uuid）
        `when`(
            permissionService.batchImportPermissions(any() ?: emptyList<PermissionCreateReq>())
        ).thenReturn(PermissionBatchImportResp(0, 0, 0, 0, emptyList()))

        val req = fullReq().copy(
            admin = TenantProvisionReq.AdminSpec(mode = "LATER"),
            roles = listOf(TenantProvisionReq.RoleSpec("acme-sales", "销售", null, listOf("acme:order:edit")))
        )

        assertThrows(ProblemException::class.java) { service.provision(req) }
        verify(roleService, never()).create(any() ?: CreateRoleReq(tenantId = 0L, name = "", code = ""))
        verify(roleService, never()).assignPermissions(any() ?: 0L, any() ?: emptyList(), any())

        // 护栏（评审 fix 1）：锁住"角色引用的 code 并入导入集"这一合并行为本身——
        // 删掉 effectivePerms 构建逻辑，batchImportPermissions 零调用，本断言即红
        @Suppress("UNCHECKED_CAST")
        val importCaptor =
            ArgumentCaptor.forClass(List::class.java) as ArgumentCaptor<List<PermissionCreateReq>>
        verify(permissionService).batchImportPermissions(importCaptor.capture() ?: emptyList())
        assertEquals(
            listOf(PermissionCreateReq(code = "acme:order:edit", name = "acme:order:edit")),
            importCaptor.value
        )
    }

    @Test
    fun `role permission codes absent from permissions section resolve via reimport`() {
        RequestContext.setUserId(7001L)
        stubTenantAndSpaces()
        // 护栏（评审 fix 2）：permissions 节为空，角色引用的 code 只能靠合并进导入集、
        // 经幂等重导入（EXISTED 同样返回 permission_id）换回 uuid 完成授权链路
        `when`(
            permissionService.batchImportPermissions(any() ?: emptyList<PermissionCreateReq>())
        ).thenReturn(
            PermissionBatchImportResp(
                1, 0, 1, 0,
                listOf(PermissionBatchImportResp.Item("acme:order:view", "EXISTED", "perm-uuid-2", null))
            )
        )
        `when`(roleService.getByCode(9001L, "acme-sales")).thenReturn(null)
        `when`(
            roleService.create(any() ?: CreateRoleReq(tenantId = 0L, name = "", code = ""))
        ).thenReturn(createdRole())

        val req = fullReq().copy(
            admin = TenantProvisionReq.AdminSpec(mode = "LATER"),
            roles = listOf(TenantProvisionReq.RoleSpec("acme-sales", "销售", null, listOf("acme:order:view")))
        )
        val resp = service.provision(req)

        assertEquals(listOf("EXISTED"), resp.permissions.map { it.status })
        assertEquals("CREATED", resp.roles.single().status)
        verify(roleService).assignPermissions(3001L, listOf("perm-uuid-2"), 7001L)
    }

    @Test
    fun `existing role is not re-assigned`() {
        RequestContext.setUserId(7001L)
        stubTenantAndSpaces()
        `when`(
            permissionService.batchImportPermissions(any() ?: emptyList<PermissionCreateReq>())
        ).thenReturn(
            PermissionBatchImportResp(
                1, 1, 0, 0,
                listOf(PermissionBatchImportResp.Item("acme:order:create", "CREATED", "perm-uuid-1", null))
            )
        )
        `when`(roleService.getByCode(9001L, "acme-sales")).thenReturn(createdRole())

        val req = fullReq().copy(
            admin = TenantProvisionReq.AdminSpec(mode = "LATER"),
            permissions = listOf(TenantProvisionReq.PermissionSpec("acme:order:create", "创建订单")),
            roles = listOf(TenantProvisionReq.RoleSpec("acme-sales", "销售", null, listOf("acme:order:create")))
        )
        val resp = service.provision(req)

        assertEquals("EXISTED", resp.roles.single().status)
        assertEquals("role-uuid-9", resp.roles.single().uuid)
        verify(roleService, never()).create(any() ?: CreateRoleReq(tenantId = 0L, name = "", code = ""))
        verify(roleService, never()).assignPermissions(any() ?: 0L, any() ?: emptyList(), any())
    }

    // ================================ Task 6：应用 + 连接器节 ================================

    private fun appSpec() = TenantProvisionReq.ApplicationSpec(
        code = "acme-enterprise-40101", name = "某某企业员工端",
        redirectUris = listOf("https://app.example.com/cb"),
        grantTypes = listOf("authorization_code", "refresh_token"),
        defaultSpaceCode = "staff"
    )

    /** `any() ?: dummy` 惯例用 dummy：ApplicationCreateReq 品牌字段无默认值，需显式传 null */
    private fun dummyCreateReq() = ApplicationCreateReq(
        code = "", name = "", description = null, appType = "WEB",
        logoUrl = null, homeUrl = null, privacyUrl = null, termsUrl = null
    )

    @Test
    fun `applications are created once with secret surfaced and bound to space`() {
        stubTenantAndSpaces()
        `when`(applicationRepository.findAppByName(9001L, "某某企业员工端")).thenReturn(null)
        // eq() 在 Kotlin 非空参数位同样返回 null（Primitives.defaultValue），Elvis 补 dummy 同 any() 惯例
        `when`(
            applicationAdminService.createApplication(eq("9001") ?: "9001", any() ?: dummyCreateReq())
        ).thenReturn(
            ApplicationSecretResp(
                id = "app-uuid-1", internalId = 6001L, clientId = "acme-enterprise-40101",
                name = "某某企业员工端", clientSecret = "one-time-secret"
            )
        )
        val req = fullReq().copy(admin = TenantProvisionReq.AdminSpec(mode = "LATER"), applications = listOf(appSpec()))
        val resp = service.provision(req)

        val app = resp.applications.single()
        assertEquals("CREATED", app.status)
        assertEquals("app-uuid-1", app.uuid)
        assertEquals("acme-enterprise-40101", app.clientId)
        assertEquals("one-time-secret", app.clientSecret)
        // defaultSpaceCode=staff → spaceUuidByCode 解析为 space-uuid-staff 后绑定
        verify(applicationSpaceService).grantAccess("app-uuid-1", "space-uuid-staff", null, null, null)
    }

    @Test
    fun `existing application by name is EXISTED without re-creating or leaking secret`() {
        stubTenantAndSpaces()
        `when`(applicationRepository.findAppByName(9001L, "某某企业员工端")).thenReturn(
            ApplicationEntity(
                id = 6002L, uuid = "app-uuid-exist", tenantId = 9001L,
                clientId = "acme-enterprise-40101", name = "某某企业员工端"
            )
        )
        val req = fullReq().copy(admin = TenantProvisionReq.AdminSpec(mode = "LATER"), applications = listOf(appSpec()))
        val resp = service.provision(req)

        val app = resp.applications.single()
        assertEquals("EXISTED", app.status)
        assertEquals("app-uuid-exist", app.uuid)
        assertEquals("acme-enterprise-40101", app.clientId)
        // secret 只在创建当次返回，EXISTED 不得带出
        assertNull(app.clientSecret)
        verify(applicationAdminService, never()).createApplication(anyString(), any() ?: dummyCreateReq())
        verify(applicationSpaceService, never()).grantAccess(any() ?: "", any() ?: "", any(), any(), any())
    }

    @Test
    fun `connectors are upserted with serialized config`() {
        stubTenantAndSpaces()
        val req = fullReq().copy(
            admin = TenantProvisionReq.AdminSpec(mode = "LATER"),
            connectors = listOf(
                TenantProvisionReq.ConnectorSpec(
                    type = "wecom", spaceCode = "staff", name = "企业微信",
                    config = mapOf("corpId" to "ww123", "agentId" to "1000002", "secret" to "s3")
                )
            )
        )
        val resp = service.provision(req)

        val connector = resp.connectors.single()
        assertEquals("UPSERTED", connector.status)
        assertEquals("staff", connector.spaceCode)
        assertEquals("wecom", connector.type)
        val configCaptor = ArgumentCaptor.forClass(String::class.java)
        verify(connectorConfigService).saveConfig(
            eq(8001L), eq("wecom") ?: "wecom", eq("企业微信") ?: "企业微信",
            configCaptor.capture() ?: "", eq(true), eq(null), eq(9001L)
        )
        // config Map 序列化为 JSON 后透传 saveConfig
        assertTrue(configCaptor.value.contains("ww123"))
        assertTrue(configCaptor.value.contains("1000002"))
    }

    @Test
    fun `grantAccess binds under provisioning tenant context despite polluted outer context`() {
        // 评审 fix 1：模拟真实 HTTP 请求已携带其他租户上下文——grantAccess 内部链路
        // （findAppByUuid/findSpaceBinding）走 andTenantIdIfScoped 谓词，裸调会被外层
        // 租户过滤掉刚建好的新租户应用/空间（IllegalArgumentException → 整单回滚）。
        // 在 mock 内捕获调用瞬间的 RequestContext，锁定"必须切回本租户上下文"。
        RequestContext.setTenantId(42L)
        stubTenantAndSpaces()
        `when`(applicationRepository.findAppByName(9001L, "某某企业员工端")).thenReturn(null)
        `when`(
            applicationAdminService.createApplication(eq("9001") ?: "9001", any() ?: dummyCreateReq())
        ).thenReturn(
            ApplicationSecretResp(
                id = "app-uuid-1", internalId = 6001L, clientId = "acme-enterprise-40101",
                name = "某某企业员工端", clientSecret = "one-time-secret"
            )
        )
        var tenantIdAtGrant: Long? = null
        doAnswer {
            tenantIdAtGrant = RequestContext.getTenantId()
            null
        }.`when`(applicationSpaceService).grantAccess(any() ?: "", any() ?: "", any(), any(), any())

        val req = fullReq().copy(admin = TenantProvisionReq.AdminSpec(mode = "LATER"), applications = listOf(appSpec()))
        val resp = service.provision(req)

        assertEquals("CREATED", resp.applications.single().status)
        // 调用瞬间上下文必须是开通目标租户（9001），不是外层污染值（42）
        assertEquals(9001L, tenantIdAtGrant)
        // withTenantContext snapshot/restore：退出后外层上下文保持原样
        assertEquals(42L, RequestContext.getTenantId())
    }
}
