package net.uiam.agent.toolprovider

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.kotlin.any
import org.mockito.kotlin.argumentCaptor
import org.mockito.kotlin.eq
import org.mockito.kotlin.mock
import org.mockito.kotlin.never
import org.mockito.kotlin.verify
import org.mockito.kotlin.whenever
import net.uiam.agent.toolprovider.domain.req.ToolProviderCreateReq
import net.uiam.agent.toolprovider.domain.req.ToolProviderUpdateReq
import net.uiam.authn.domain.model.ToolPepPolicy
import net.uiam.authn.domain.req.ApplicationCreateReq
import net.uiam.authn.domain.req.ApplicationSecretRotateReq
import net.uiam.authn.domain.resp.ApplicationResp
import net.uiam.authn.domain.resp.ApplicationSecretResp
import net.uiam.authn.domain.resp.ApplicationSecretRotateResp
import net.uiam.authn.service.IApplicationAdminService
import net.uiam.authn.service.IApplicationSecretService
import org.springframework.context.ApplicationEventPublisher
import net.uiam.core.context.RequestContext
import tech.zhenbei.unilibs.common.util.json.JacksonUtils
import tech.zhenbei.unilibs.rest.problem.ProblemException
import java.time.OffsetDateTime

/**
 * 工具提供方管理面服务单测（UTIS v1 Task 5）。
 *
 * 直构造 service；`ToolProviderRepository` 与 `IApplicationAdminService`/`IApplicationSecretService`
 * 用 mockito-kotlin mock（Kotlin 非空参数 + matcher 必须走 mockito-kotlin，否则
 * Mockito 原生 eq/any 返回 null 触发 NPE）。凭据一次性与 policy 元数据回环是
 * 本测试组的核心断言（Review Focus 5）。
 */
class ToolProviderAdminServiceTest {

    private val repository = mock<ToolProviderRepository>()
    private val applicationAdminService = mock<IApplicationAdminService>()
    private val applicationSecretService = mock<IApplicationSecretService>()
    private val eventPublisher = mock<ApplicationEventPublisher>()

    private lateinit var service: ToolProviderAdminService

    @BeforeEach
    fun setUp() {
        org.mockito.kotlin.reset(repository, applicationAdminService, applicationSecretService, eventPublisher)
        service = ToolProviderAdminService(repository, applicationAdminService, applicationSecretService, eventPublisher)
        RequestContext.setTenant(1L, "tenant-one")
        RequestContext.setUserId(100L)
    }

    @AfterEach
    fun tearDown() {
        RequestContext.clear()
    }

    // ========== 测试 fixtures ==========

    private fun record(
        id: Long = 7L,
        uuid: String = "tp-uuid-1",
        code: String = "acme",
        pepApplicationId: Long? = 9L,
        status: Int = 1,
    ): ToolProviderRecord = ToolProviderRecord(
        id = id,
        uuid = uuid,
        tenantId = 1L,
        code = code,
        displayName = "UniCRM",
        providerType = "native_dual_mode",
        resourceIndicator = "https://tools.example.com/acme",
        pepApplicationId = pepApplicationId,
        status = status,
        createdAt = OffsetDateTime.now(),
    )

    private fun applicationResp(clientId: String): ApplicationResp {
        val now = OffsetDateTime.now()
        return ApplicationResp(
            id = "app-uuid-9",
            code = "tool-pep-acme",
            name = "工具提供方 · UniCRM",
            description = null,
            appType = "SERVICE",
            protocol = "OIDC",
            clientId = clientId,
            redirectUris = emptyList(),
            grantTypes = listOf("client_credentials"),
            scopes = emptyList(),
            tokenEndpointAuthMethod = "client_secret_basic",
            status = "ACTIVE",
            logoUrl = null,
            homeUrl = null,
            privacyUrl = null,
            termsUrl = null,
            approvalNotes = null,
            createdAt = now,
            updatedAt = now,
        )
    }

    // ========== Step 1 用例（brief） ==========

    @Test
    fun `create with pep application returns one time credentials`() {
        whenever(repository.findByCode(1L, "acme")).thenReturn(null)
        whenever(repository.nextId()).thenReturn(7L)
        whenever(repository.resolveApplicationUuidsByIds(setOf(9L))).thenReturn(mapOf(9L to "app-uuid-9"))
        whenever(
            applicationAdminService.createApplication(eq("1"), any())
        ).thenReturn(
            ApplicationSecretResp(id = "app-uuid-9", internalId = 9L, clientId = "cid", clientSecret = "sec")
        )

        val resp = service.create(
            1L,
            ToolProviderCreateReq(
                code = "acme",
                displayName = "UniCRM",
                providerType = "native_dual_mode",
                resourceIndicator = "https://tools.example.com/acme",
            ),
        )

        // 一次性凭据随创建响应出网（Review Focus 5）
        assertNotNull(resp.pepCredentials)
        assertEquals("cid", resp.pepCredentials!!.clientId)
        assertEquals("sec", resp.pepCredentials!!.clientSecret)
        assertEquals("app-uuid-9", resp.pepApplicationUuid)
        assertEquals("acme", resp.code)
        assertEquals("native_dual_mode", resp.providerType)

        // M2M 供给请求形状（照 BridgeSourceLifecycleService 语义）
        val appCaptor = argumentCaptor<ApplicationCreateReq>()
        verify(applicationAdminService).createApplication(eq("1"), appCaptor.capture())
        val appReq = appCaptor.firstValue
        assertEquals("tool-pep-acme", appReq.code)
        assertEquals("SERVICE", appReq.appType)
        assertEquals(listOf("client_credentials"), appReq.grantTypes)
        assertEquals("SERVICE_ACCOUNT", appReq.serviceAccountMemberType)
        assertTrue(appReq.tags.contains("tool_pep"))

        // tool_pep_policy 元数据经 ToolPepPolicy.fromMetadata 可完整回环；
        // 三个 allow_* 开关显式写入（缺席时 fromMetadata 默认放行，存储不得依赖该默认）
        val metadata = JacksonUtils.parseMap(appReq.presetCustomClientMetadata!!)
        val policy = ToolPepPolicy.fromMetadata(metadata)!!
        assertTrue(policy.enabled)
        assertEquals(setOf("acme"), policy.allowedProviderCodes)
        assertTrue(policy.allowManifestSync)
        assertTrue(policy.allowPdpDelegatedCheck)
        assertFalse(policy.allowOutboundTokenBroker)

        // 行侧只落 PEP 应用内部 id，凭据明文绝不进 agent_tool_providers
        val recordCaptor = argumentCaptor<ToolProviderRecord>()
        verify(repository).insert(recordCaptor.capture())
        assertEquals(9L, recordCaptor.firstValue.pepApplicationId)
        assertNull(recordCaptor.firstValue.allowedClientTrustLevels)
    }

    @Test
    fun `get never returns pep credentials`() {
        whenever(repository.findByUuid(1L, "tp-uuid-1")).thenReturn(record(pepApplicationId = 9L))
        whenever(repository.resolveApplicationUuidsByIds(setOf(9L))).thenReturn(mapOf(9L to "app-uuid-9"))
        whenever(repository.countEnabledToolsByProviderIds(1L, setOf(7L))).thenReturn(mapOf(7L to 3L))

        val resp = service.get(1L, "tp-uuid-1")

        assertNull(resp.pepCredentials)
        assertEquals("app-uuid-9", resp.pepApplicationUuid)
        assertEquals(3L, resp.toolCount)
    }

    @Test
    fun `duplicate code is rejected`() {
        whenever(repository.findByCode(1L, "acme")).thenReturn(record())

        val ex = assertThrows(ProblemException::class.java) {
            service.create(
                1L,
                ToolProviderCreateReq(
                    code = "acme",
                    displayName = "UniCRM",
                    providerType = "native_dual_mode",
                    resourceIndicator = "https://tools.example.com/acme",
                ),
            )
        }
        assertEquals("tool_provider_code_conflict", ex.code)
        verify(applicationAdminService, never()).createApplication(eq("1"), any())
    }

    @Test
    fun `rotate returns fresh secret and keeps row linkage`() {
        whenever(repository.findByUuid(1L, "tp-uuid-1")).thenReturn(record(pepApplicationId = 9L))
        val now = OffsetDateTime.now()
        whenever(
            applicationSecretService.rotateSecret(eq("9"), any())
        ).thenReturn(
            ApplicationSecretRotateResp(
                clientSecret = "fresh-secret",
                secretExposedAt = now,
                oldSecretExpiresAt = now.plusSeconds(172800),
            )
        )
        whenever(applicationAdminService.getApplication("9")).thenReturn(applicationResp(clientId = "cid"))

        val resp = service.rotateSecret(1L, "tp-uuid-1")

        assertEquals("cid", resp.clientId)
        assertEquals("fresh-secret", resp.clientSecret)
        assertEquals(now, resp.secretExposedAt)
        assertNotNull(resp.oldSecretExpiresAt)
        // 行联动不变：轮换不回写 agent_tool_providers（明文/尾巴都不落该表）
        verify(repository, never()).update(any())
    }

    @Test
    fun `delete soft deletes and disables pep application`() {
        whenever(repository.findByUuid(1L, "tp-uuid-1")).thenReturn(record(pepApplicationId = 9L))

        service.delete(1L, "tp-uuid-1")

        verify(applicationAdminService).suspendApplication("9")
        verify(repository).markDeleted(1L, "tp-uuid-1")
    }

    // ========== 补充用例 ==========

    @Test
    fun `create without pep application skips provisioning`() {
        whenever(repository.findByCode(1L, "acme")).thenReturn(null)
        whenever(repository.nextId()).thenReturn(7L)

        val resp = service.create(
            1L,
            ToolProviderCreateReq(
                code = "acme",
                displayName = "UniCRM",
                providerType = "native_dual_mode",
                resourceIndicator = "https://tools.example.com/acme",
                createPepApplication = false,
            ),
        )

        assertNull(resp.pepCredentials)
        assertNull(resp.pepApplicationUuid)
        verify(applicationAdminService, never()).createApplication(eq("1"), any())
    }

    @Test
    fun `update applies explicit fields only and returns no credentials`() {
        whenever(repository.findByUuid(1L, "tp-uuid-1")).thenReturn(record(pepApplicationId = 9L))
        whenever(repository.resolveApplicationUuidsByIds(setOf(9L))).thenReturn(mapOf(9L to "app-uuid-9"))
        whenever(repository.countEnabledToolsByProviderIds(1L, setOf(7L))).thenReturn(emptyMap())

        val resp = service.update(
            1L,
            "tp-uuid-1",
            ToolProviderUpdateReq(displayName = "UniCRM 2", requireDpop = true),
        )

        assertEquals("UniCRM 2", resp.displayName)
        assertTrue(resp.requireDpop)
        assertEquals(1, resp.status)
        assertEquals("https://tools.example.com/acme", resp.resourceIndicator)
        assertNull(resp.pepCredentials)

        val captor = argumentCaptor<ToolProviderRecord>()
        verify(repository).update(captor.capture())
        assertEquals("UniCRM 2", captor.firstValue.displayName)
        assertTrue(captor.firstValue.requireDpop)
        assertEquals(1, captor.firstValue.status)
        assertEquals("acme", captor.firstValue.code)
    }

    @Test
    fun `disabling a provider suspends its pep application`() {
        whenever(repository.findByUuid(1L, "tp-uuid-1")).thenReturn(record(pepApplicationId = 9L, status = 1))
        whenever(repository.resolveApplicationUuidsByIds(setOf(9L))).thenReturn(mapOf(9L to "app-uuid-9"))
        whenever(repository.countEnabledToolsByProviderIds(1L, setOf(7L))).thenReturn(emptyMap())

        val resp = service.update(1L, "tp-uuid-1", ToolProviderUpdateReq(status = 0))

        assertEquals(0, resp.status)
        // 状态传播：停用提供方必须同步停用 PEP M2M 应用（吊销 token + 置停用），
        // 不然禁用提供方后凭据仍可换票
        verify(applicationAdminService).suspendApplication("9")
        verify(applicationAdminService, never()).activateApplication(any())
    }

    @Test
    fun `enabling a provider resumes its pep application`() {
        whenever(repository.findByUuid(1L, "tp-uuid-1")).thenReturn(record(pepApplicationId = 9L, status = 0))
        whenever(repository.resolveApplicationUuidsByIds(setOf(9L))).thenReturn(mapOf(9L to "app-uuid-9"))
        whenever(repository.countEnabledToolsByProviderIds(1L, setOf(7L))).thenReturn(emptyMap())

        val resp = service.update(1L, "tp-uuid-1", ToolProviderUpdateReq(status = 1))

        assertEquals(1, resp.status)
        verify(applicationAdminService).activateApplication("9")
        verify(applicationAdminService, never()).suspendApplication(any())
    }

    @Test
    fun `update without status change does not touch the pep application`() {
        whenever(repository.findByUuid(1L, "tp-uuid-1")).thenReturn(record(pepApplicationId = 9L, status = 1))

        service.update(1L, "tp-uuid-1", ToolProviderUpdateReq(displayName = "UniCRM 3"))

        verify(applicationAdminService, never()).suspendApplication(any())
        verify(applicationAdminService, never()).activateApplication(any())
    }

    @Test
    fun `update rejects status outside the 0 1 domain`() {
        // status 值域只有 0（停用）/ 1（启用）：越界值此前会「只落行、不触 PEP 应用」，
        // 造成行与应用状态漂移——现在必须在服务层拒绝（VALIDATION_ERROR）
        whenever(repository.findByUuid(1L, "tp-uuid-1")).thenReturn(record(pepApplicationId = 9L, status = 1))

        val ex = assertThrows(ProblemException::class.java) {
            service.update(1L, "tp-uuid-1", ToolProviderUpdateReq(status = 7))
        }
        assertEquals("validation_error", ex.code)
        // 拒绝路径不得产生任何副作用：不触 PEP 应用、不落行
        verify(applicationAdminService, never()).suspendApplication(any())
        verify(applicationAdminService, never()).activateApplication(any())
        verify(repository, never()).update(any())
    }

    @Test
    fun `pageTools returns provider tools with parsed default obligations`() {
        whenever(repository.findByUuid(1L, "tp-uuid-1")).thenReturn(record(id = 7L, uuid = "tp-uuid-1"))
        val row = ToolProviderRepository.ManagedToolRow(
            id = 501L,
            uuid = "tool-uuid-501",
            tenantId = 1L,
            name = "acme.rest.leads",
            localName = "rest.leads",
            displayName = "REST leads",
            description = "企业面 REST 资源",
            category = "rest_api",
            riskLevel = "write",
            requiredPermission = null,
            dataClassification = "INTERNAL",
            defaultObligations = """{"mask_fields":["phone","mobile"]}""",
            syncStatus = "active",
            status = 1,
        )
        whenever(
            repository.pageManagedToolsByProviderId(
                tenantId = eq(1L),
                providerId = eq(7L),
                q = eq("leads"),
                category = eq("rest_api"),
                syncStatus = eq("active"),
                pageNum = eq(1L),
                pageSize = eq(20L),
            )
        ).thenReturn(tech.zhenbei.unilibs.rest.pagination.PageResult.of(listOf(row), 1L, 1L, 20L))

        val page = service.pageTools(
            tenantId = 1L,
            providerUuid = "tp-uuid-1",
            q = "leads",
            category = "rest_api",
            syncStatus = "active",
            pageNum = 1L,
            pageSize = 20L,
        )

        assertEquals(1L, page.pagination.total)
        val item = page.data.single()
        assertEquals("tool-uuid-501", item.uuid)
        assertEquals("acme.rest.leads", item.name)
        assertEquals("rest.leads", item.localName)
        assertEquals("write", item.riskLevel)
        assertEquals("INTERNAL", item.dataClassification)
        assertEquals(listOf("phone", "mobile"), item.defaultObligations?.get("mask_fields"))
    }

    @Test
    fun `pageTools throws tool_provider_not_found when provider uuid is unknown`() {
        whenever(repository.findByUuid(1L, "missing")).thenReturn(null)

        val ex = assertThrows(ProblemException::class.java) {
            service.pageTools(tenantId = 1L, providerUuid = "missing")
        }
        assertEquals("tool_provider_not_found", ex.code)
    }
}
