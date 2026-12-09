package net.uiam.bridge.lifecycle

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.ArgumentMatchers.anyLong
import org.mockito.Mockito.mock
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.mockito.kotlin.any
import org.mockito.kotlin.anyOrNull
import org.mockito.kotlin.eq
import org.mockito.kotlin.never
import net.uiam.authn.domain.req.ApplicationCreateReq
import net.uiam.authn.domain.req.ApplicationSecretRotateReq
import net.uiam.authn.domain.resp.ApplicationResp
import net.uiam.authn.domain.resp.ApplicationSecretResp
import net.uiam.authn.domain.resp.ApplicationSecretRotateResp
import net.uiam.authn.service.IApplicationAdminService
import net.uiam.authn.service.IApplicationSecretService
import net.uiam.authz.domain.resp.PermissionResp
import net.uiam.authz.domain.resp.RoleResp
import net.uiam.authz.service.IRoleService
import net.uiam.authz.service.ITenantPermissionService
import net.uiam.bridge.domain.req.BridgeClaimReq
import net.uiam.bridge.domain.req.SovereigntyTransitionReq
import net.uiam.bridge.service.IBridgeSourceLifecycleService
import net.uiam.bridge.service.IdentitySourceRespAssembler
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.IdentitySourceEntity
import net.uiam.core.domain.entity.TenantEntity
import net.uiam.core.domain.enums.bridge.BridgeEntityType
import net.uiam.core.domain.enums.bridge.SovereigntyMode
import net.uiam.core.domain.req.IdentitySourceCreateReq
import net.uiam.core.repository.IdentitySourceBindingRepository
import net.uiam.core.repository.IdentitySourceRepository
import net.uiam.core.repository.SpaceRepository
import net.uiam.core.repository.TenantRepository
import net.uiam.core.service.identity.IIdentitySourceService
import net.uiam.core.service.identity.IMembershipBaseService
import net.uiam.dept.domain.resp.OrganizationResp
import net.uiam.dept.service.IOrganizationService
import tech.zhenbei.unilibs.rest.problem.ProblemException
import java.time.OffsetDateTime

/**
 * Sidecar 身份源生命周期服务单测（mockito-kotlin）：
 *
 * - createSidecarSource 供给 client_credentials M2M 应用并一次性返回凭据；
 * - 三阶段主权状态机的合法边与拒绝边（含 writeback_enabled 约束）；
 * - claim 仅在 hybrid 下放行，claim_all / 按 uuids 两种解锁粒度；
 * - rotateSecret 返回一次性新密钥并落脱敏尾巴；deleteSource 有绑定即拒绝。
 */
class BridgeSourceLifecycleServiceTest {

    private val identitySourceRepository = mock(IdentitySourceRepository::class.java)
    private val bindingRepository = mock(IdentitySourceBindingRepository::class.java)
    private val tenantRepository = mock(TenantRepository::class.java)
    private val spaceRepository = mock(SpaceRepository::class.java)
    private val applicationAdminService = mock(IApplicationAdminService::class.java)
    private val applicationSecretService = mock(IApplicationSecretService::class.java)
    private val identitySourceService = mock(IIdentitySourceService::class.java)
    private val organizationService = mock(IOrganizationService::class.java)
    private val membershipService = mock(IMembershipBaseService::class.java)
    private val roleService = mock(IRoleService::class.java)
    private val tenantPermissionService = mock(ITenantPermissionService::class.java)
    private val assembler = mock(IdentitySourceRespAssembler::class.java)

    private val service: IBridgeSourceLifecycleService = BridgeSourceLifecycleService(
        identitySourceRepository,
        bindingRepository,
        tenantRepository,
        spaceRepository,
        applicationAdminService,
        applicationSecretService,
        identitySourceService,
        organizationService,
        membershipService,
        roleService,
        tenantPermissionService,
        assembler,
    )

    /** mockito 5 + Kotlin 下 ArgumentCaptor.capture() 有 null 检查限制，用列表捕获落库实体 */
    private val insertedSources = mutableListOf<IdentitySourceEntity>()

    init {
        RequestContext.clear()
    }

    private fun sidecarSource(
        id: Long = 1L,
        mode: SovereigntyMode = SovereigntyMode.ERP_MASTER,
        applicationId: Long? = 77L,
        writeback: Boolean = false,
    ) = IdentitySourceEntity(
        id = id,
        uuid = "01980000-0000-7000-8000-00000000aa01",
        tenantId = 1L,
        name = "老 ERP",
        code = "legacy-erp",
        type = IdentitySourceRepository.SOURCE_TYPE_SIDECAR,
        spaceId = 9L,
        sovereigntyMode = mode,
        writebackEnabled = writeback,
        sidecarApplicationId = applicationId,
        sidecarSecretSuffix = "lain",
    )

    private fun stubAssembler(entity: IdentitySourceEntity) {
        `when`(assembler.toResp(entity)).thenReturn(baseResp(entity))
    }

    /** 装配器 mock 的基础出网视图（实体直映射）。 */
    private fun baseResp(entity: IdentitySourceEntity) =
        net.uiam.core.domain.resp.IdentitySourceResp(
            id = entity.uuid,
            internalId = entity.id,
            name = entity.name,
            type = entity.type,
            code = entity.code,
            sovereigntyMode = entity.sovereigntyMode,
            writebackEnabled = entity.writebackEnabled,
            clientSecretMasked = "••••••••" + (entity.sidecarSecretSuffix ?: ""),
        )

    /** OrganizationResp 构造器全字段兜底（仅测试关心的字段非空） */
    private fun organization(id: String, internalId: Long) = OrganizationResp(
        id = id, tenantId = "t", parentId = null, type = null, code = id, name = id,
        description = null, leaderId = null, parentPath = null, treePath = null, path = null,
        level = null, sortOrder = null, status = null, quotaMaxUsers = null, quotaMaxDepts = null,
        createdAt = null, updatedAt = null, internalId = internalId,
    )

    // ================================ createSidecarSource ================================

    @Test
    fun `createSidecarSource provisions a client_credentials application and returns one-time credentials`() {
        `when`(spaceRepository.findSpaceByUuid("sp-uuid-1")).thenReturn(
            net.uiam.core.domain.entity.SpaceEntity(id = 9L, uuid = "sp-uuid-1", code = "erp", name = "ERP 空间")
        )
        `when`(tenantRepository.findTenantById(1L)).thenReturn(TenantEntity(id = 1L, uuid = "tenant-uuid-1", name = "Acme"))
        // IApplicationAdminService 契约 = 租户内部 id 字符串（Task 12 E2E 实证：传 uuid 会
        // 在 ApplicationAdminServiceImpl.doCreateApplication 的 toLongOrNull 处 500）
        `when`(applicationAdminService.createApplication(eq("1"), any<ApplicationCreateReq>())).thenAnswer { invocation ->
            val req = invocation.getArgument<ApplicationCreateReq>(1)
            // 断言 M2M 应用形状：SERVICE 类型 + 仅 client_credentials 授权 + SA 载体 + erp_sidecar 标签
            assertEquals("SERVICE", req.appType)
            assertEquals(listOf("client_credentials"), req.grantTypes)
            assertEquals("SERVICE_ACCOUNT", req.serviceAccountMemberType)
            assertEquals(9L, req.spaceId)
            assertEquals(true, req.tags.contains("erp_sidecar"))
            assertEquals(true, req.code.startsWith("erp-sidecar-"))
            assertEquals("ERP Sidecar · 老 ERP", req.name)
            ApplicationSecretResp(id = "app-uuid", internalId = 77L, clientId = "c-1", clientSecret = "cs-plain")
        }
        `when`(identitySourceRepository.insert(anyOrNull())).thenAnswer { invocation ->
            val entity = invocation.getArgument<IdentitySourceEntity>(0)
            insertedSources += entity
            1
        }
        // 装配器按传入实体直映射（insert 后的实体已带 id/uuid）
        `when`(assembler.toResp(org.mockito.kotlin.anyOrNull<IdentitySourceEntity>())).thenAnswer { invocation ->
            baseResp(invocation.getArgument<IdentitySourceEntity>(0))
        }

        val req = IdentitySourceCreateReq(name = "老 ERP", type = "erp_sidecar", spaceUuid = "sp-uuid-1")
        val resp = service.createSidecarSource(1L, req)

        // 一次性凭据与主权初值
        assertEquals("cs-plain", resp.sidecarCredentials?.clientSecret)
        assertEquals("c-1", resp.sidecarCredentials?.clientId)
        assertEquals(SovereigntyMode.ERP_MASTER, resp.sovereigntyMode)
        // 落库的源行：绑应用 + 脱敏尾巴（明文后 4 位）+ 空间
        assertEquals(1, insertedSources.size)
        val source = insertedSources.single()
        assertEquals(77L, source.sidecarApplicationId)
        assertEquals(SovereigntyMode.ERP_MASTER, source.sovereigntyMode)
        assertEquals(9L, source.spaceId)
        assertEquals("cs-plain".takeLast(4), source.sidecarSecretSuffix)
        assertEquals("erp_sidecar", source.type)
    }

    @Test
    fun `createSidecarSource without space_uuid fails validation`() {
        val ex = assertThrows<ProblemException> {
            service.createSidecarSource(1L, IdentitySourceCreateReq(name = "老 ERP", type = "erp_sidecar"))
        }
        assertEquals("validation_error", ex.code)
        verify(applicationAdminService, never()).createApplication(any(), any())
    }

    @Test
    fun `createSidecarSource with writeback_enabled on erp_master is rejected`() {
        val ex = assertThrows<ProblemException> {
            service.createSidecarSource(
                1L,
                IdentitySourceCreateReq(name = "老 ERP", type = "erp_sidecar", spaceUuid = "sp-uuid-1", writebackEnabled = true)
            )
        }
        assertEquals("sovereignty_transition_invalid", ex.code)
    }

    // ================================ transitionSovereignty ================================

    @Test
    fun `transition erp_master to uiam_master is rejected with sovereignty_transition_invalid`() {
        `when`(identitySourceRepository.findByUuid("src-1")).thenReturn(sidecarSource(mode = SovereigntyMode.ERP_MASTER))

        val ex = assertThrows<ProblemException> {
            service.transitionSovereignty("src-1", SovereigntyTransitionReq(targetMode = SovereigntyMode.UIAM_MASTER))
        }
        assertEquals("sovereignty_transition_invalid", ex.code)
        // 消息点名两端模式
        assertEquals(true, ex.message?.contains("erp_master") ?: false)
        assertEquals(true, ex.message?.contains("uiam_master") ?: false)
        verify(identitySourceRepository, never()).updateBridgeFlags(anyLong(), anyOrNull(), anyOrNull(), anyOrNull())
    }

    @Test
    fun `transition to uiam_master unlocks every binding of the source`() {
        val source = sidecarSource(mode = SovereigntyMode.HYBRID)
        `when`(identitySourceRepository.findByUuid("src-1")).thenReturn(source)
        stubAssembler(source.copy(sovereigntyMode = SovereigntyMode.UIAM_MASTER))

        service.transitionSovereignty("src-1", SovereigntyTransitionReq(targetMode = SovereigntyMode.UIAM_MASTER))

        verify(bindingRepository).setManaged(1L, null, null, false)
        verify(identitySourceRepository).updateBridgeFlags(1L, SovereigntyMode.UIAM_MASTER, null, null)
    }

    @Test
    fun `transition back to erp_master re-locks every binding of the source`() {
        // 回滚前 hybrid 阶段存在混合托管位（claim 过的 false + 未接管的 true）；
        // null/null = 全实体族全绑定，进入 erp_master 必须全部重新上锁（恢复源端唯一事实源不变量）
        val source = sidecarSource(mode = SovereigntyMode.HYBRID)
        `when`(identitySourceRepository.findByUuid("src-1")).thenReturn(source)
        stubAssembler(source.copy(sovereigntyMode = SovereigntyMode.ERP_MASTER))

        service.transitionSovereignty("src-1", SovereigntyTransitionReq(targetMode = SovereigntyMode.ERP_MASTER))

        verify(bindingRepository).setManaged(1L, null, null, true)
        // 评审修复（D10）：目标 erp_master 时回写强制关闭——请求不带 writeback_enabled 也落 false
        verify(identitySourceRepository).updateBridgeFlags(1L, SovereigntyMode.ERP_MASTER, null, false)
    }

    @Test
    fun `hybrid to erp_master without writeback_enabled forces writeback off in the result`() {
        // 评审修复（D10）：hybrid 阶段曾开启回写，回退 erp_master 时请求不携带
        // writeback_enabled（= 保持现值）——结果必须强制 false，不能把 true 带回源端主权
        val source = sidecarSource(mode = SovereigntyMode.HYBRID, writeback = true)
        `when`(identitySourceRepository.findByUuid("src-1")).thenReturn(source)
        stubAssembler(source.copy(sovereigntyMode = SovereigntyMode.ERP_MASTER, writebackEnabled = false))

        val resp = service.transitionSovereignty("src-1", SovereigntyTransitionReq(targetMode = SovereigntyMode.ERP_MASTER))

        assertEquals(SovereigntyMode.ERP_MASTER, resp.sovereigntyMode)
        assertEquals(false, resp.writebackEnabled, "erp_master 结果不得保留 writeback_enabled = true")
        verify(identitySourceRepository).updateBridgeFlags(1L, SovereigntyMode.ERP_MASTER, null, false)
    }

    @Test
    fun `transition from uiam_master requires force`() {
        `when`(identitySourceRepository.findByUuid("src-1")).thenReturn(sidecarSource(mode = SovereigntyMode.UIAM_MASTER))

        val ex = assertThrows<ProblemException> {
            service.transitionSovereignty("src-1", SovereigntyTransitionReq(targetMode = SovereigntyMode.HYBRID, force = false))
        }
        assertEquals("sovereignty_transition_invalid", ex.code)

        stubAssembler(sidecarSource(mode = SovereigntyMode.HYBRID))
        service.transitionSovereignty("src-1", SovereigntyTransitionReq(targetMode = SovereigntyMode.HYBRID, force = true))
        verify(identitySourceRepository).updateBridgeFlags(1L, SovereigntyMode.HYBRID, null, null)
    }

    @Test
    fun `transition whose resulting mode is erp_master rejects writeback_enabled`() {
        `when`(identitySourceRepository.findByUuid("src-1")).thenReturn(sidecarSource(mode = SovereigntyMode.HYBRID))

        val ex = assertThrows<ProblemException> {
            service.transitionSovereignty(
                "src-1",
                SovereigntyTransitionReq(targetMode = SovereigntyMode.ERP_MASTER, writebackEnabled = true)
            )
        }
        assertEquals("sovereignty_transition_invalid", ex.code)
        verify(identitySourceRepository, never()).updateBridgeFlags(anyLong(), anyOrNull(), anyOrNull(), anyOrNull())
    }

    @Test
    fun `transition to hybrid may enable writeback in the same call`() {
        val source = sidecarSource(mode = SovereigntyMode.ERP_MASTER)
        `when`(identitySourceRepository.findByUuid("src-1")).thenReturn(source)
        stubAssembler(source.copy(sovereigntyMode = SovereigntyMode.HYBRID, writebackEnabled = true))

        val resp = service.transitionSovereignty(
            "src-1",
            SovereigntyTransitionReq(targetMode = SovereigntyMode.HYBRID, writebackEnabled = true)
        )

        assertEquals(SovereigntyMode.HYBRID, resp.sovereigntyMode)
        assertEquals(true, resp.writebackEnabled)
        verify(identitySourceRepository).updateBridgeFlags(1L, SovereigntyMode.HYBRID, null, true)
    }

    @Test
    fun `transition to hybrid persists mode and writeback flag`() {
        val source = sidecarSource(mode = SovereigntyMode.UIAM_MASTER)
        `when`(identitySourceRepository.findByUuid("src-1")).thenReturn(source)
        stubAssembler(source.copy(sovereigntyMode = SovereigntyMode.HYBRID, writebackEnabled = true))

        val resp = service.transitionSovereignty(
            "src-1",
            SovereigntyTransitionReq(targetMode = SovereigntyMode.HYBRID, writebackEnabled = true, force = true)
        )

        assertEquals(SovereigntyMode.HYBRID, resp.sovereigntyMode)
        assertEquals(true, resp.writebackEnabled)
        verify(identitySourceRepository).updateBridgeFlags(1L, SovereigntyMode.HYBRID, null, true)
    }

    // ================================ claim ================================

    @Test
    fun `claim outside hybrid fails with sovereignty_claim_not_allowed`() {
        `when`(identitySourceRepository.findByUuid("src-1")).thenReturn(sidecarSource(mode = SovereigntyMode.ERP_MASTER))

        val ex = assertThrows<ProblemException> {
            service.claim("src-1", BridgeClaimReq(claimAll = true))
        }
        assertEquals("sovereignty_claim_not_allowed", ex.code)
        verify(bindingRepository, never()).setManaged(anyLong(), anyOrNull(), anyOrNull(), anyOrNull())
    }

    @Test
    fun `claim_all unlocks every binding while claim by uuids unlocks only those`() {
        val source = sidecarSource(mode = SovereigntyMode.HYBRID)
        `when`(identitySourceRepository.findByUuid("src-1")).thenReturn(source)
        `when`(bindingRepository.setManaged(eq(1L), eq(null), eq(null), eq(false))).thenReturn(12)
        `when`(organizationService.getByUuid("org-1")).thenReturn(organization("org-1", 11L))
        `when`(organizationService.getByUuid("org-2")).thenReturn(organization("org-2", 12L))
        `when`(bindingRepository.setManaged(eq(1L), eq(BridgeEntityType.ORG), eq(listOf(11L, 12L)), eq(false))).thenReturn(2)

        val all = service.claim("src-1", BridgeClaimReq(claimAll = true))
        assertEquals(12, all.claimed)
        verify(bindingRepository).setManaged(1L, null, null, false)

        val partial = service.claim("src-1", BridgeClaimReq(entityType = BridgeEntityType.ORG, uuids = listOf("org-1", "org-2")))
        assertEquals(BridgeEntityType.ORG, partial.entityType)
        assertEquals(2, partial.claimed)
        verify(bindingRepository).setManaged(1L, BridgeEntityType.ORG, listOf(11L, 12L), false)
    }

    @Test
    fun `claim_all with entity_type unlocks only that entity type`() {
        // 评审修复（D10）：claim_all + entity_type = USER 只解锁 user 绑定——
        // entityType=null 才是全类型；org/role 等其他实体的托管位不受影响
        val source = sidecarSource(mode = SovereigntyMode.HYBRID)
        `when`(identitySourceRepository.findByUuid("src-1")).thenReturn(source)
        `when`(bindingRepository.setManaged(eq(1L), eq(BridgeEntityType.USER), eq(null), eq(false))).thenReturn(3)

        val resp = service.claim("src-1", BridgeClaimReq(claimAll = true, entityType = BridgeEntityType.USER))

        assertEquals(BridgeEntityType.USER, resp.entityType)
        assertEquals(3, resp.claimed)
        verify(bindingRepository).setManaged(1L, BridgeEntityType.USER, null, false)
    }

    @Test
    fun `claim by uuids without entity_type fails validation`() {
        `when`(identitySourceRepository.findByUuid("src-1")).thenReturn(sidecarSource(mode = SovereigntyMode.HYBRID))

        val ex = assertThrows<ProblemException> {
            service.claim("src-1", BridgeClaimReq(uuids = listOf("org-1")))
        }
        assertEquals("validation_error", ex.code)
    }

    @Test
    fun `claim resolves internal ids for membership role permission and role_assignment`() {
        val source = sidecarSource(mode = SovereigntyMode.HYBRID)
        `when`(identitySourceRepository.findByUuid("src-1")).thenReturn(source)
        `when`(membershipService.getByUuid("m-1")).thenReturn(
            net.uiam.core.domain.resp.MembershipResp(
                id = "m-1", tenantId = "t", spaceId = null, username = "alice",
                memberType = "STANDARD", status = 1, isPrimary = true, createdAt = null, updatedAt = null,
                internalId = 21L,
            )
        )
        `when`(roleService.getByUuid("r-1")).thenReturn(
            RoleResp(
                id = "r-1", tenantId = "t", name = "n", code = "c", type = "T",
                status = 1, sort = 0, isDefault = false, description = null, remark = null, createdAt = null,
                internalId = 22L,
            )
        )
        `when`(tenantPermissionService.getTenantPermission("p-1")).thenReturn(PermissionResp(id = "p-1", internalId = 23L))
        `when`(
            bindingRepository.findByUuids(1L, BridgeEntityType.ROLE_ASSIGNMENT, listOf("bind-1"))
        ).thenReturn(
            listOf(net.uiam.core.domain.entity.IdentitySourceBindingEntity(id = 1L, sourceId = 1L, entityType = BridgeEntityType.ROLE_ASSIGNMENT, internalId = 24L))
        )
        `when`(bindingRepository.setManaged(eq(1L), anyOrNull(), anyOrNull(), eq(false))).thenReturn(1)

        assertEquals(1, service.claim("src-1", BridgeClaimReq(entityType = BridgeEntityType.USER, uuids = listOf("m-1"))).claimed)
        verify(bindingRepository).setManaged(1L, BridgeEntityType.USER, listOf(21L), false)
        assertEquals(1, service.claim("src-1", BridgeClaimReq(entityType = BridgeEntityType.ROLE, uuids = listOf("r-1"))).claimed)
        verify(bindingRepository).setManaged(1L, BridgeEntityType.ROLE, listOf(22L), false)
        assertEquals(1, service.claim("src-1", BridgeClaimReq(entityType = BridgeEntityType.PERMISSION, uuids = listOf("p-1"))).claimed)
        verify(bindingRepository).setManaged(1L, BridgeEntityType.PERMISSION, listOf(23L), false)
        assertEquals(1, service.claim("src-1", BridgeClaimReq(entityType = BridgeEntityType.ROLE_ASSIGNMENT, uuids = listOf("bind-1"))).claimed)
        verify(bindingRepository).setManaged(1L, BridgeEntityType.ROLE_ASSIGNMENT, listOf(24L), false)
    }

    // ================================ rotateSecret ================================

    @Test
    fun `rotateSecret returns the new secret and the old secret expiry and stores the suffix`() {
        val source = sidecarSource()
        `when`(identitySourceRepository.findByUuid("src-1")).thenReturn(source)
        `when`(applicationSecretService.rotateSecret(eq("77"), any<ApplicationSecretRotateReq>())).thenReturn(
            ApplicationSecretRotateResp(
                clientSecret = "cs-brand-new",
                secretExposedAt = OffsetDateTime.now(),
                oldSecretExpiresAt = OffsetDateTime.now().plusHours(48),
            )
        )
        `when`(applicationAdminService.getApplication("77")).thenReturn(
            ApplicationResp(
                id = "app-uuid", internalId = 77L, code = "c-1", name = "ERP Sidecar",
                description = null, appType = "SERVICE", protocol = "oauth", clientId = "c-1",
                redirectUris = emptyList(), grantTypes = listOf("client_credentials"), scopes = emptyList(),
                tokenEndpointAuthMethod = "client_secret_basic", status = "1",
                logoUrl = null, homeUrl = null, privacyUrl = null, termsUrl = null,
                approvalNotes = null, createdAt = OffsetDateTime.now(), updatedAt = OffsetDateTime.now(),
            )
        )

        val resp = service.rotateSecret("src-1")

        assertEquals("c-1", resp.clientId)
        assertEquals("cs-brand-new", resp.clientSecret)
        assertEquals(true, resp.oldSecretExpiresAt != null)
        verify(identitySourceRepository).updateSidecarCredential(1L, 77L, "-new")
    }

    // ================================ 非 sidecar 源拒绝 ================================

    @Test
    fun `lifecycle actions on a non-sidecar source fail validation`() {
        `when`(identitySourceRepository.findByUuid("src-ldap")).thenReturn(
            sidecarSource().copy(type = "ldap")
        )

        assertEquals(
            "validation_error",
            assertThrows<ProblemException> { service.rotateSecret("src-ldap") }.code
        )
        assertEquals(
            "validation_error",
            assertThrows<ProblemException> {
                service.transitionSovereignty("src-ldap", SovereigntyTransitionReq(targetMode = SovereigntyMode.HYBRID))
            }.code
        )
        assertEquals(
            "validation_error",
            assertThrows<ProblemException> { service.claim("src-ldap", BridgeClaimReq(claimAll = true)) }.code
        )
        assertEquals(
            "validation_error",
            assertThrows<ProblemException> { service.deleteSource("src-ldap") }.code
        )
    }

    // ================================ deleteSource ================================

    @Test
    fun `deleteSource refuses a source that still has bindings`() {
        val source = sidecarSource()
        `when`(identitySourceRepository.findByUuid("src-1")).thenReturn(source)
        `when`(bindingRepository.countBySource(1L)).thenReturn(3)

        val ex = assertThrows<ProblemException> { service.deleteSource("src-1") }
        assertEquals("validation_error", ex.code)
        assertEquals(true, ex.message?.contains("仍有同步绑定") ?: false)
        verify(identitySourceService, never()).delete("src-1")
        verify(applicationAdminService, never()).suspendApplication(any())
    }

    @Test
    fun `deleteSource suspends the bound application and soft deletes the source`() {
        val source = sidecarSource()
        `when`(identitySourceRepository.findByUuid("src-1")).thenReturn(source)
        `when`(bindingRepository.countBySource(1L)).thenReturn(0)

        service.deleteSource("src-1")

        verify(applicationAdminService).suspendApplication("77")
        verify(identitySourceService).delete("src-1")
    }
}
