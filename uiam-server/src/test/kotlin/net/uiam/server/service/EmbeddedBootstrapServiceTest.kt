package net.uiam.server.service

import tools.jackson.databind.json.JsonMapper
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.Mockito.`when`
import org.mockito.Mockito.any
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
import net.uiam.authn.service.IApplicationKeyService
import net.uiam.authn.service.IApplicationSpaceService
import net.uiam.authn.service.ICredentialBaseService
import net.uiam.authn.tracker.RedisLoginAttemptTracker
import net.uiam.authz.domain.enums.DataScopeEnum
import net.uiam.authz.domain.enums.SpecialRoleEnum
import net.uiam.authz.domain.resp.RoleResp
import net.uiam.authz.service.IRoleService
import net.uiam.core.config.EmbeddedModeProperties
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.entity.WebhookEntity
import net.uiam.core.domain.req.SpaceCreateReq
import net.uiam.core.domain.req.TenantCreateReq
import net.uiam.core.domain.resp.SpaceResp
import net.uiam.core.domain.resp.TenantResp
import net.uiam.core.domain.entity.TenantEntity
import net.uiam.core.repository.TenantRepository
import net.uiam.core.repository.WebhookRepository
import net.uiam.core.service.identity.IMembershipInternalService
import net.uiam.core.service.impl.SaveWebhookReq
import net.uiam.core.service.impl.WebhookServiceImpl
import net.uiam.core.service.system.ITenantService
import net.uiam.core.service.tenant.ITenantSettingsService
import net.uiam.core.service.user.ISpaceService
import net.uiam.dept.domain.enums.OrganizationTypeEnum
import net.uiam.dept.domain.req.CreateOrgReq
import net.uiam.dept.domain.resp.OrganizationResp
import net.uiam.dept.service.IOrganizationService
import tech.zhenbei.unilibs.common.util.json.JacksonUtils
import org.junit.jupiter.api.assertThrows
import org.springframework.boot.DefaultApplicationArguments
import org.springframework.security.crypto.password.PasswordEncoder
import java.time.OffsetDateTime

/**
 * 嵌入式单租户自举测试（spec 2026-12-07 §4.1-5：启动期单事务幂等自举器）。
 *
 * 覆盖两条主线：
 * 1. 首启全量播种：唯一 ENTERPRISE 租户（绝不创建 system 租户）+ default/eiam 空间 +
 *    根组织 + 初始管理员（tenant_admin+space_admin，不绑 system_admin）+ 登录客户端
 *    （ensureActiveKey 恰一次）+ Broker M2M（preset secret + 双 policy metadata +
 *    SA 绑 tenant_admin，spaceId=null）+ 租户级 webhook（spaceId=0）。
 * 2. 重启幂等：已有管理员不覆盖密码；secret 未变零写跳过、env 变更轮换哈希；
 *    webhook 更新不重复建；webhookUrl 未配置时整步跳过。
 *
 * 注：`any() ?: dummy` 是本仓库 Kotlin+Mockito 的既定写法（见 TenantProvisioningServiceTest）。
 */
class EmbeddedBootstrapServiceTest {

    private val tenantService = mock(ITenantService::class.java)
    private val spaceService = mock(ISpaceService::class.java)
    private val organizationService = mock(IOrganizationService::class.java)
    private val membershipInternalService = mock(IMembershipInternalService::class.java)
    private val credentialBaseService = mock(ICredentialBaseService::class.java)
    private val roleService = mock(IRoleService::class.java)
    private val tenantSettingsService = mock(ITenantSettingsService::class.java)
    private val applicationAdminService = mock(IApplicationAdminService::class.java)
    private val applicationSpaceService = mock(IApplicationSpaceService::class.java)
    private val applicationKeyService = mock(IApplicationKeyService::class.java)
    private val applicationRepository = mock(ApplicationRepository::class.java)
    private val tenantRepository = mock(TenantRepository::class.java)
    private val webhookRepository = mock(WebhookRepository::class.java)
    private val webhookService = mock(WebhookServiceImpl::class.java)
    private val redisLoginAttemptTracker = mock(RedisLoginAttemptTracker::class.java)
    private val passwordEncoder = mock(PasswordEncoder::class.java)

    private lateinit var service: EmbeddedBootstrapService

    @BeforeEach
    fun setUp() {
        service = EmbeddedBootstrapService(
            tenantService,
            spaceService,
            organizationService,
            membershipInternalService,
            credentialBaseService,
            roleService,
            tenantSettingsService,
            applicationAdminService,
            applicationSpaceService,
            applicationKeyService,
            applicationRepository,
            tenantRepository,
            webhookRepository,
            webhookService,
            redisLoginAttemptTracker,
            passwordEncoder,
            JsonMapper.builder().findAndAddModules().build()
        )
    }

    @AfterEach
    fun tearDown() = RequestContext.clear()

    // ================================ fixtures ================================

    private val tenantId = 9001L
    private val spaceId = 8001L
    private val loginAppId = 6001L
    private val brokerAppId = 6002L
    private val saMembershipId = 7002L
    private val adminMembershipId = 7001L

    private fun embeddedProps(
        brokerClientSecret: String = "secret-1",
        webhookUrl: String? = "https://lexcorp.example.com/callbacks/uiam",
        webhookSecret: String? = "webhook-secret-0123456789"
    ) = EmbeddedModeProperties(
        enabled = true,
        tenantCode = "default",
        tenantName = "Default Workspace",
        adminUsername = "admin",
        adminPassword = "boot-Password1",
        brokerClientId = "lexcorp-broker",
        brokerClientSecret = brokerClientSecret,
        allowedAudiences = listOf("lexcorp-dsh"),
        webhookUrl = webhookUrl,
        webhookSecret = webhookSecret
    )

    private fun tenantResp() = TenantResp(
        id = "tenant-uuid-1", code = "default", name = "Default Workspace"
    ).apply { internalId = tenantId }

    /** 外来租户（非嵌入租户）：独占检查用 */
    private fun foreignTenant(id: Long, code: String) = TenantEntity(
        id = id, uuid = "tenant-uuid-$code", code = code, name = "Legacy Tenant $code"
    )

    private fun spaceResp() = SpaceResp(
        id = "space-uuid-default", internalId = spaceId, code = "default",
        name = "默认空间", tenantId = "tenant-uuid-1", description = null,
        status = 1, createdAt = "2026-12-08T00:00:00Z", updatedAt = "2026-12-08T00:00:00Z"
    )

    private fun adminMembership() = MembershipEntity(
        id = adminMembershipId, uuid = "membership-uuid-1", username = "admin"
    )

    private fun builtinRole(enum: SpecialRoleEnum, internalId: Long) = RoleResp(
        id = "role-uuid-${enum.code}",
        internalId = internalId,
        tenantId = null,
        internalTenantId = 0L,
        name = enum.displayName,
        code = enum.code,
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

    private fun appSecretResp(uuid: String, internalId: Long, clientId: String, secret: String?) =
        ApplicationSecretResp(id = uuid, internalId = internalId, clientId = clientId, name = clientId, clientSecret = secret)

    private fun applicationEntity(id: Long, clientId: String) = ApplicationEntity(
        id = id, uuid = "app-uuid-$clientId", tenantId = tenantId, clientId = clientId, name = clientId
    )

    private fun webhookEntity(id: Long) = WebhookEntity(
        id = id, tenantId = tenantId, spaceId = 0, name = "uiam-embedded-webhook"
    )

    private fun orgResp() = OrganizationResp(
        id = "org-uuid-1", tenantId = "tenant-uuid-1", parentId = null,
        type = OrganizationTypeEnum.DEPARTMENT, code = "default", name = "默认组织",
        description = null, leaderId = null, parentPath = null, treePath = null,
        path = null, level = null, sortOrder = null, status = 1,
        quotaMaxUsers = null, quotaMaxDepts = null, createdAt = null, updatedAt = null
    )

    /** spec §4.1-5 的双 policy JSON 期望值（测试侧独立构造，作对照基准） */
    private fun expectedBrokerMetadata(): String {
        val metadata = linkedMapOf<String, Any>(
            "agent_broker_policy" to linkedMapOf(
                "enabled" to true,
                "allowed_audiences" to listOf("lexcorp-dsh"),
                "allow_delegation_on_behalf_of" to true,
                "allow_autonomous_issuance" to true,
                "max_hosted_agents_per_tenant" to 500,
                "unknown_tool_mode" to "POLICY_FALLBACK"
            ),
            "token_exchange_claim_policy" to linkedMapOf(
                "allowed_principal_types" to listOf("workflow-runner", "chat-session", "preset-sync"),
                "allowed_extra_claims" to listOf("tenant_id", "run_uuid", "session_uuid", "trace_id"),
                "allow_external_tenant_id" to true,
                "ttl_overrides_seconds" to linkedMapOf("chat-session" to 86400),
                "max_ttl_seconds" to 86400
            )
        )
        return JsonMapper.builder().findAndAddModules().build().writeValueAsString(metadata)
    }

    private val brokerGrantTypes = listOf(
        "client_credentials", "urn:ietf:params:oauth:grant-type:token-exchange"
    )

    private val brokerScopes = listOf("openid", "profile", "email")

    private val expectedWebhookEvents = listOf(
        "user.created", "user.updated", "user.disabled", "user.activated",
        "agent.created", "agent.activated", "agent.suspended", "agent.retired",
        "agent.orphaned", "agent.approval.requested", "agent.approval.decided",
        "token.revoked"
    )

    private fun dummyCreateReq() = ApplicationCreateReq(
        code = "", name = "", description = null, appType = "WEB",
        logoUrl = null, homeUrl = null, privacyUrl = null, termsUrl = null
    )

    private fun dummyWebhookReq() = SaveWebhookReq(name = "", url = "", events = emptyList())

    private fun dummyOrgReq() = CreateOrgReq(
        tenantId = "", parentId = null, type = OrganizationTypeEnum.DEPARTMENT, code = "", name = "",
        description = null, leaderId = null
    )

    /** 按 req.code 分发创建结果（登录客户端 / broker 两个内部建应用调用共用一个 stub） */
    private fun stubCreateApplicationByCode() {
        `when`(
            applicationAdminService.createApplication(anyString() ?: "$tenantId", any() ?: dummyCreateReq())
        ).thenAnswer { inv ->
            val req = inv.getArgument<ApplicationCreateReq>(1)
            when (req.code) {
                "default-login-client" ->
                    appSecretResp("app-uuid-default-login-client", loginAppId, "default-login-client", "one-time-login-secret")
                "lexcorp-broker" ->
                    appSecretResp("app-uuid-lexcorp-broker", brokerAppId, "lexcorp-broker", "secret-1")
                else -> throw IllegalArgumentException("unexpected createApplication: ${req.code}")
            }
        }
    }

    /** 首启 stub：全部查空，全量走创建路径 */
    private fun stubFirstBoot() {
        `when`(tenantService.getTenantByCode("default")).thenReturn(null)
        `when`(tenantRepository.findTenantsExcluding(null)).thenReturn(emptyList())
        `when`(tenantService.createTenant(any() ?: TenantCreateReq(code = "", name = "")))
            .thenReturn(tenantResp())
        `when`(spaceService.getByCode(tenantId, "default")).thenReturn(null)
        `when`(spaceService.createSpace(any() ?: SpaceCreateReq(code = "", name = "")))
            .thenReturn(spaceResp())
        `when`(organizationService.getByCode(tenantId, "default")).thenReturn(null)
        `when`(organizationService.create(any() ?: dummyOrgReq()))
            .thenReturn(orgResp())
        `when`(membershipInternalService.getByIdentifierInTenant(tenantId, "admin")).thenReturn(null)
        doReturn(adminMembership()).`when`(membershipInternalService).createWithProfile(
            tenantId, spaceId, "admin", null, null, "admin", MembershipEntity.MEMBER_TYPE_ADMIN, null
        )
        `when`(roleService.getByCode(0L, SpecialRoleEnum.TENANT_ADMIN.code)).thenReturn(
            builtinRole(SpecialRoleEnum.TENANT_ADMIN, 200001L)
        )
        `when`(roleService.getByCode(0L, SpecialRoleEnum.SPACE_ADMIN.code)).thenReturn(
            builtinRole(SpecialRoleEnum.SPACE_ADMIN, 300001L)
        )
        `when`(applicationRepository.findAppByClientId("default-login-client")).thenReturn(null)
        `when`(applicationRepository.findAppByClientId("lexcorp-broker")).thenReturn(null)
        stubCreateApplicationByCode()
        `when`(applicationRepository.findServiceAccountMembershipIdByClientId("lexcorp-broker")).thenReturn(saMembershipId)
        `when`(webhookRepository.findByTenantAndName(tenantId, 0L, "uiam-embedded-webhook")).thenReturn(null)
    }

    // ================================ Test 1：首启全量播种 ================================

    @Test
    fun `first boot creates single enterprise tenant, default eiam space, admin with tenant_admin+space_admin, login client with active key, broker M2M with preset secret + broker & B9 policies + SA tenant_admin, and tenant-wide webhook`() {
        // 模拟外层已有污染上下文：自举必须 snapshot/restore，不遗留不破坏
        RequestContext.setTenantId(42L)
        stubFirstBoot()
        var webhookTenantAtCreate: Long? = null
        var webhookSpaceAtCreate: Long? = null
        doAnswer {
            webhookTenantAtCreate = RequestContext.getTenantId()
            webhookSpaceAtCreate = RequestContext.getSpaceId()
            webhookEntity(5100L)
        }.`when`(webhookService).create(any() ?: dummyWebhookReq())

        val result = service.bootstrap(embeddedProps())

        // ---- 1. 唯一租户：code=default、ENTERPRISE、-1/-1 配额；绝不触碰 system 租户 ----
        val tenantCaptor = ArgumentCaptor.forClass(TenantCreateReq::class.java)
        verify(tenantService, times(1)).createTenant(tenantCaptor.capture() ?: TenantCreateReq(code = "", name = ""))
        assertEquals("default", tenantCaptor.value.code)
        assertEquals("ENTERPRISE", tenantCaptor.value.type)
        assertEquals(-1, tenantCaptor.value.quotaUsers)
        assertEquals(-1, tenantCaptor.value.quotaSpaces)
        verify(tenantService, never()).getTenantByCode("system")
        verify(tenantSettingsService).initTenantSettings(tenantId, -1, -1)

        // ---- 2. 默认空间（eiam/tenant）与根组织 ----
        val spaceCaptor = ArgumentCaptor.forClass(SpaceCreateReq::class.java)
        verify(spaceService).createSpace(spaceCaptor.capture() ?: SpaceCreateReq(code = "", name = ""))
        assertEquals("default", spaceCaptor.value.code)
        assertEquals("eiam", spaceCaptor.value.mode)
        assertEquals("tenant", spaceCaptor.value.tier)
        val orgCaptor = ArgumentCaptor.forClass(CreateOrgReq::class.java)
        verify(organizationService).create(orgCaptor.capture() ?: dummyOrgReq())
        assertEquals("default", orgCaptor.value.code)
        assertEquals("tenant-uuid-1", orgCaptor.value.tenantId)

        // ---- 3. 初始管理员：密码凭证 + 解锁节流器 + tenant_admin/space_admin，不绑 system_admin ----
        verify(credentialBaseService).createPasswordCredentialForMembership(
            adminMembershipId, tenantId, "admin", "boot-Password1"
        )
        verify(redisLoginAttemptTracker).unlock("$tenantId:admin")
        verify(roleService).assignToUser(adminMembershipId, 200001L, adminMembershipId, null)
        verify(roleService).assignToUser(adminMembershipId, 300001L, adminMembershipId, null)
        verify(roleService, never()).getByCode(anyLong(), eq("system_admin") ?: "system_admin")

        // ---- 4. 登录客户端 + 密钥预热恰一次（内部 id=6001） ----
        verify(applicationKeyService, times(1)).ensureActiveKey(loginAppId)
        verify(applicationKeyService, never()).ensureActiveKey(brokerAppId)

        // ---- 5. Broker M2M：SA 以 MACHINE 主体绑 tenant_admin，spaceId=null ----
        verify(roleService).assignToMachine(saMembershipId, 200001L, saMembershipId, null)

        // ---- 6. 租户级 webhook：spaceId=0 上下文内创建 ----
        verify(webhookRepository).findByTenantAndName(tenantId, 0L, "uiam-embedded-webhook")
        assertEquals(0L, webhookSpaceAtCreate)
        assertEquals(tenantId, webhookTenantAtCreate)
        verify(webhookService).create(
            SaveWebhookReq(
                name = "uiam-embedded-webhook",
                url = "https://lexcorp.example.com/callbacks/uiam",
                events = expectedWebhookEvents,
                secret = "webhook-secret-0123456789"
            )
        )
        verify(webhookService, never()).update(anyLong(), any() ?: dummyWebhookReq())

        // ---- 返回值与上下文恢复 ----
        assertEquals(tenantId, result.tenantId)
        assertEquals("default", result.tenantCode)
        assertEquals(spaceId, result.defaultSpaceId)
        assertEquals(adminMembershipId, result.adminMembershipId)
        assertEquals(loginAppId, result.loginClientInternalId)
        assertEquals(brokerAppId, result.brokerApplicationInternalId)
        assertEquals(42L, RequestContext.getTenantId())

        // ---- 创建请求参数逐字段核对（两个 createApplication 调用） ----
        @Suppress("UNCHECKED_CAST")
        val reqCaptor =
            ArgumentCaptor.forClass(ApplicationCreateReq::class.java) as ArgumentCaptor<ApplicationCreateReq>
        verify(applicationAdminService, times(2)).createApplication(anyString() ?: "$tenantId", reqCaptor.capture() ?: dummyCreateReq())
        val loginReq = reqCaptor.allValues.first { it.code == "default-login-client" }
        assertEquals("UIAM Login Client", loginReq.name)
        assertTrue(loginReq.isDefaultLogin)
        assertEquals(listOf("password", "authorization_code", "refresh_token"), loginReq.grantTypes)
        assertEquals("default", loginReq.defaultSpaceCode)
        val brokerReq = reqCaptor.allValues.first { it.code == "lexcorp-broker" }
        assertEquals("SERVICE", brokerReq.appType)
        assertEquals(brokerGrantTypes, brokerReq.grantTypes)
        assertEquals(brokerScopes, brokerReq.scopes)
        assertEquals("secret-1", brokerReq.presetClientSecret)
        // metadata 必须同时携带 broker 与 token-exchange 两个 policy（结构化对比，不比 JSON 字面量）
        val parsed = JacksonUtils.parseMap(brokerReq.presetCustomClientMetadata ?: "")
        val brokerPolicy = parsed?.get("agent_broker_policy") as? Map<*, *>
        val tokenPolicy = parsed?.get("token_exchange_claim_policy") as? Map<*, *>
        assertEquals(true, brokerPolicy?.get("enabled"))
        assertEquals(listOf("lexcorp-dsh"), brokerPolicy?.get("allowed_audiences"))
        assertEquals("POLICY_FALLBACK", brokerPolicy?.get("unknown_tool_mode"))
        assertEquals(
            listOf("workflow-runner", "chat-session", "preset-sync"),
            tokenPolicy?.get("allowed_principal_types")
        )
        assertEquals(
            listOf("tenant_id", "run_uuid", "session_uuid", "trace_id"),
            tokenPolicy?.get("allowed_extra_claims")
        )
        assertEquals(true, tokenPolicy?.get("allow_external_tenant_id"))
        assertEquals(mapOf("chat-session" to 86400), tokenPolicy?.get("ttl_overrides_seconds"))
        assertEquals(86400, tokenPolicy?.get("max_ttl_seconds"))
        // 登录客户端建好后绑默认空间（uuid 链路）
        verify(applicationSpaceService).grantAccess("app-uuid-default-login-client", "space-uuid-default", null, null, null)
    }

    // ================================ Test 2：重启幂等 ================================

    @Test
    fun `second boot keeps existing tenant and admin password untouched while re-binding roles`() {
        stubSecondBootCommon()
        stubExistingBroker(brokerClientSecret = "secret-1")
        `when`(passwordEncoder.matches(anyString() ?: "", anyString() ?: "")).thenReturn(true)

        val result = service.bootstrap(embeddedProps())

        // 已有租户：不重建、不重置 settings
        verify(tenantService, never()).createTenant(any() ?: TenantCreateReq(code = "", name = ""))
        verify(tenantSettingsService, never()).initTenantSettings(anyLong(), eq(-1), eq(-1))
        // 已有管理员：绝不覆盖密码（评审焦点 2），但内置角色幂等重绑
        verify(membershipInternalService, never()).createWithProfile(
            any() ?: 0L, any() ?: 0L, anyString(), any(), any(), any(), anyString(), any()
        )
        verify(credentialBaseService, never()).createPasswordCredentialForMembership(
            any() ?: 0L, any() ?: 0L, anyString(), anyString()
        )
        verify(roleService).assignToUser(adminMembershipId, 200001L, adminMembershipId, null)
        verify(roleService).assignToUser(adminMembershipId, 300001L, adminMembershipId, null)
        // 已有登录客户端：不重建，密钥预热仍指向既有内部 id
        verify(applicationAdminService, never()).createApplication(anyString(), any() ?: dummyCreateReq())
        verify(applicationKeyService).ensureActiveKey(loginAppId)
        assertEquals(adminMembershipId, result.adminMembershipId)
    }

    @Test
    fun `unchanged broker secret on restart is zero-write`() {
        stubSecondBootCommon()
        stubExistingBroker(brokerClientSecret = "secret-1")
        `when`(
            passwordEncoder.matches(eq("secret-1") ?: "secret-1", eq("stored-bcrypt-hash-1") ?: "stored-bcrypt-hash-1")
        ).thenReturn(true)

        service.bootstrap(embeddedProps(brokerClientSecret = "secret-1"))

        // secret 未变 + grantTypes/metadata 已对齐 → 整个应用零写
        verify(applicationAdminService, never()).createApplication(anyString(), any() ?: dummyCreateReq())
        verify(applicationRepository, never()).updateApp(any() ?: applicationEntity(0L, ""))
        // SA 绑定仍幂等重申
        verify(roleService).assignToMachine(saMembershipId, 200001L, saMembershipId, null)
    }

    @Test
    fun `changed broker secret on restart rotates stored hash idempotently`() {
        stubSecondBootCommon()
        stubExistingBroker(brokerClientSecret = "secret-1")
        `when`(
            passwordEncoder.matches(eq("secret-2") ?: "secret-2", eq("stored-bcrypt-hash-1") ?: "stored-bcrypt-hash-1")
        ).thenReturn(false)
        `when`(passwordEncoder.encode("secret-2")).thenReturn("stored-bcrypt-hash-2")

        service.bootstrap(embeddedProps(brokerClientSecret = "secret-2"))

        val updateCaptor = ArgumentCaptor.forClass(ApplicationEntity::class.java)
        verify(applicationRepository).updateApp(updateCaptor.capture() ?: applicationEntity(0L, ""))
        assertEquals("{bcrypt}stored-bcrypt-hash-2", updateCaptor.value.secret)
        // 轮换同时把 grantTypes/metadata 对齐到配置值
        assertEquals(
            brokerGrantTypes,
            JacksonUtils.parseList(updateCaptor.value.allowedGrantTypes.orEmpty(), String::class.java)
        )
        assertEquals(
            JacksonUtils.parseMap(expectedBrokerMetadata()),
            JacksonUtils.parseMap(updateCaptor.value.customClientMetadata.orEmpty())
        )
        verify(applicationAdminService, never()).createApplication(anyString(), any() ?: dummyCreateReq())
    }

    @Test
    fun `existing webhook is updated with events and secret instead of duplicated`() {
        stubSecondBootCommon()
        stubExistingBroker(brokerClientSecret = "secret-1")
        `when`(passwordEncoder.matches(anyString() ?: "", anyString() ?: "")).thenReturn(true)
        val existing = webhookEntity(5100L).apply {
            url = "https://old.example.com/hook"
            events = "[\"user.created\"]"
            secret = "old-webhook-secret"
        }
        `when`(webhookRepository.findByTenantAndName(tenantId, 0L, "uiam-embedded-webhook")).thenReturn(existing)
        `when`(webhookService.update(anyLong(), any() ?: dummyWebhookReq())).thenReturn(webhookEntity(5100L))

        service.bootstrap(embeddedProps())

        verify(webhookService, never()).create(any() ?: dummyWebhookReq())
        // 全原始值 verify（匹配器与原始值不可混用）
        verify(webhookService).update(
            5100L,
            SaveWebhookReq(
                name = "uiam-embedded-webhook",
                url = "https://lexcorp.example.com/callbacks/uiam",
                events = expectedWebhookEvents,
                secret = "webhook-secret-0123456789"
            )
        )
    }

    @Test
    fun `no webhook step at all when webhookUrl is null`() {
        stubSecondBootCommon()
        stubExistingBroker(brokerClientSecret = "secret-1")
        `when`(passwordEncoder.matches(anyString() ?: "", anyString() ?: "")).thenReturn(true)

        service.bootstrap(embeddedProps(webhookUrl = null, webhookSecret = null))

        verify(webhookRepository, never()).findByTenantAndName(anyLong(), anyLong(), anyString())
        verify(webhookService, never()).create(any() ?: dummyWebhookReq())
        verify(webhookService, never()).update(anyLong(), any() ?: dummyWebhookReq())
    }

    // ================================ Runner ================================

    @Test
    fun `runner validates config then delegates to bootstrap service`() {
        // 满足 validateOrThrow 的完整配置（secret >= 32）
        val props = EmbeddedModeProperties(
            enabled = true,
            tenantCode = "default",
            adminUsername = "admin",
            adminPassword = "boot-Password1",
            brokerClientId = "lexcorp-broker",
            brokerClientSecret = "broker-secret-0123456789abcdefgh"
        )
        val bootstrapService = mock(EmbeddedBootstrapService::class.java)
        val runner = net.uiam.server.runner.EmbeddedBootstrapRunner(props, bootstrapService)

        runner.run(DefaultApplicationArguments())

        verify(bootstrapService).bootstrap(props)
    }

    @Test
    fun `runner fails closed on reserved tenant code before bootstrapping`() {
        val props = embeddedProps().copy(tenantCode = "system")
        val bootstrapService = mock(EmbeddedBootstrapService::class.java)
        val runner = net.uiam.server.runner.EmbeddedBootstrapRunner(props, bootstrapService)

        val thrown = assertThrows<IllegalStateException> { runner.run(DefaultApplicationArguments()) }

        assertTrue(thrown.message!!.contains("reserved"))
        verify(bootstrapService, never()).bootstrap(any() ?: embeddedProps())
    }

    // ================================ 独占检查（评审 finding 1） ================================

    @Test
    fun `foreign tenants with embedded tenant absent abort bootstrap before anything is created`() {
        // 嵌入租户尚不存在：此刻库内任何租户都是外来租户，必须在 createTenant 之前拒绝——
        // 否则 tenantCode 变更会静默造出第二个租户
        `when`(tenantService.getTenantByCode("default")).thenReturn(null)
        `when`(tenantRepository.findTenantsExcluding(null))
            .thenReturn(listOf(foreignTenant(9100L, "legacy"), foreignTenant(9200L, "old-workspace")))

        val thrown = assertThrows<IllegalStateException> { service.bootstrap(embeddedProps()) }

        assertTrue(thrown.message!!.contains("独占数据库"))
        assertTrue(thrown.message!!.contains("非嵌入租户"))
        // 整个播种流程零副作用：租户没建，其余步骤一律未触碰
        verify(tenantService, never()).createTenant(any() ?: TenantCreateReq(code = "", name = ""))
        verify(spaceService, never()).getByCode(anyLong(), anyString())
        verify(organizationService, never()).getByCode(anyLong(), anyString())
        verify(membershipInternalService, never()).getByIdentifierInTenant(anyLong(), anyString())
        verify(applicationAdminService, never()).createApplication(anyString(), any() ?: dummyCreateReq())
        verify(webhookRepository, never()).findByTenantAndName(anyLong(), anyLong(), anyString())
        verify(webhookService, never()).create(any() ?: dummyWebhookReq())
    }

    @Test
    fun `embedded tenant coexisting with a foreign tenant aborts bootstrap`() {
        // 嵌入租户已存在：按内部 id 排除自身后再查（code 被改的遗留行也算外来租户）
        stubSecondBootCommon()
        `when`(tenantRepository.findTenantsExcluding(tenantId)).thenReturn(listOf(foreignTenant(9100L, "legacy")))

        val thrown = assertThrows<IllegalStateException> { service.bootstrap(embeddedProps()) }

        assertTrue(thrown.message!!.contains("独占数据库"))
        assertTrue(thrown.message!!.contains("legacy"))
        verify(tenantService, never()).createTenant(any() ?: TenantCreateReq(code = "", name = ""))
        verify(spaceService, never()).createSpace(any() ?: SpaceCreateReq(code = "", name = ""))
        verify(membershipInternalService, never()).createWithProfile(
            any() ?: 0L, any() ?: 0L, anyString(), any(), any(), any(), anyString(), any()
        )
        verify(applicationAdminService, never()).createApplication(anyString(), any() ?: dummyCreateReq())
        verify(applicationKeyService, never()).ensureActiveKey(anyLong())
        verify(webhookService, never()).create(any() ?: dummyWebhookReq())
    }

    // ================================ fail-fast 锚点（评审 finding 2/3/4） ================================

    @Test
    fun `login client creation with null uuid fails fast instead of silently skipping default space binding`() {
        stubFirstBoot()
        // 只把登录客户端的创建结果改成 id（uuid）为空，其余步骤正常；
        // 复刻 stubCreateApplicationByCode 已注册的 stub 须用 do 家族（when 形态会先命中旧 stub）
        doAnswer { inv ->
            val req = inv.getArgument<ApplicationCreateReq>(1)
            if (req.code == "default-login-client") {
                ApplicationSecretResp(
                    id = null, internalId = loginAppId,
                    clientId = "default-login-client", name = "default-login-client",
                    clientSecret = "one-time-login-secret"
                )
            } else {
                appSecretResp("app-uuid-lexcorp-broker", brokerAppId, "lexcorp-broker", "secret-1")
            }
        }.`when`(applicationAdminService)
            .createApplication(anyString() ?: "$tenantId", any() ?: dummyCreateReq())

        val thrown = assertThrows<IllegalStateException> { service.bootstrap(embeddedProps()) }

        assertTrue(thrown.message!!.contains("登录客户端UUID为空"))
        // 绝不静默跳过默认空间绑定
        verify(applicationSpaceService, never())
            .grantAccess("app-uuid-default-login-client", "space-uuid-default", null, null, null)
    }

    @Test
    fun `broker client creation with null internal id fails fast instead of returning silent null`() {
        stubFirstBoot()
        // 只把 broker 的创建结果改成 internalId 为空，其余步骤正常（do 家族复刻 stub，理由同上）
        doAnswer { inv ->
            val req = inv.getArgument<ApplicationCreateReq>(1)
            if (req.code == "lexcorp-broker") {
                ApplicationSecretResp(
                    id = "app-uuid-lexcorp-broker", internalId = null,
                    clientId = "lexcorp-broker", name = "lexcorp-broker",
                    clientSecret = "secret-1"
                )
            } else {
                appSecretResp("app-uuid-default-login-client", loginAppId, "default-login-client", "one-time-login-secret")
            }
        }.`when`(applicationAdminService)
            .createApplication(anyString() ?: "$tenantId", any() ?: dummyCreateReq())

        val thrown = assertThrows<IllegalStateException> { service.bootstrap(embeddedProps()) }

        assertTrue(thrown.message!!.contains("Broker M2M 应用内部ID为空"))
        // 半成品上不再继续：SA 绑定与登录密钥预热都不应发生
        verify(roleService, never()).assignToMachine(saMembershipId, 200001L, saMembershipId, null)
        verify(applicationKeyService, never()).ensureActiveKey(anyLong())
    }

    @Test
    fun `missing broker service account membership fails fast instead of warn-and-skip`() {
        stubSecondBootCommon()
        stubExistingBroker(brokerClientSecret = "secret-1")
        `when`(passwordEncoder.matches(anyString() ?: "", anyString() ?: "")).thenReturn(true)
        // 运营者删除了 sa-${brokerClientId} 成员：必须拒绝启动，而不是跳过 tenant_admin 绑定
        `when`(applicationRepository.findServiceAccountMembershipIdByClientId("lexcorp-broker")).thenReturn(null)

        val thrown = assertThrows<IllegalStateException> { service.bootstrap(embeddedProps()) }

        assertTrue(thrown.message!!.contains("sa-lexcorp-broker"))
        assertTrue(thrown.message!!.contains("SERVICE_ACCOUNT"))
        verify(roleService, never()).assignToMachine(saMembershipId, 200001L, saMembershipId, null)
    }

    // ================================ helpers ================================

    /** 重启 stub：租户/空间/组织/管理员/登录客户端全部已存在 */
    private fun stubSecondBootCommon() {
        `when`(tenantService.getTenantByCode("default")).thenReturn(tenantResp())
        `when`(tenantRepository.findTenantsExcluding(tenantId)).thenReturn(emptyList())
        `when`(spaceService.getByCode(tenantId, "default")).thenReturn(spaceResp())
        `when`(organizationService.getByCode(tenantId, "default"))
            .thenReturn(orgResp())
        `when`(membershipInternalService.getByIdentifierInTenant(tenantId, "admin")).thenReturn(adminMembership())
        `when`(roleService.getByCode(0L, SpecialRoleEnum.TENANT_ADMIN.code)).thenReturn(
            builtinRole(SpecialRoleEnum.TENANT_ADMIN, 200001L)
        )
        `when`(roleService.getByCode(0L, SpecialRoleEnum.SPACE_ADMIN.code)).thenReturn(
            builtinRole(SpecialRoleEnum.SPACE_ADMIN, 300001L)
        )
        `when`(applicationRepository.findAppByClientId("default-login-client"))
            .thenReturn(applicationEntity(loginAppId, "default-login-client"))
        `when`(applicationRepository.findServiceAccountMembershipIdByClientId("lexcorp-broker")).thenReturn(saMembershipId)
        `when`(webhookRepository.findByTenantAndName(tenantId, 0L, "uiam-embedded-webhook")).thenReturn(null)
        `when`(webhookService.create(any() ?: dummyWebhookReq())).thenReturn(webhookEntity(5100L))
    }

    /** 已存在 broker 应用（{bcrypt} 哈希 + 已对齐的 grantTypes/metadata） */
    private fun stubExistingBroker(brokerClientSecret: String) {
        val existing = ApplicationEntity(
            id = brokerAppId, uuid = "app-uuid-lexcorp-broker", tenantId = tenantId,
            clientId = "lexcorp-broker", name = "UIAM Broker Client",
            secret = "{bcrypt}stored-bcrypt-hash-1",
            allowedGrantTypes = JacksonUtils.convertJsonStr(brokerGrantTypes),
            customClientMetadata = expectedBrokerMetadata()
        )
        `when`(applicationRepository.findAppByClientId("lexcorp-broker")).thenReturn(existing)
    }
}
