package net.uiam.agent.toolprovider

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.kotlin.any
import org.mockito.kotlin.argumentCaptor
import org.mockito.kotlin.eq
import org.mockito.kotlin.mock
import org.mockito.kotlin.isNull
import org.mockito.kotlin.never
import org.mockito.kotlin.reset
import org.mockito.kotlin.times
import org.mockito.kotlin.verify
import org.mockito.kotlin.whenever
import org.springframework.context.ApplicationEventPublisher
import net.uiam.agent.toolprovider.domain.req.ManifestPermission
import net.uiam.agent.toolprovider.domain.req.ManifestTool
import net.uiam.agent.toolprovider.domain.req.ToolProviderManifestReq
import net.uiam.authn.domain.model.ToolPepPolicy
import net.uiam.authz.domain.resp.PermissionResp
import net.uiam.authz.service.ITenantPermissionService
import net.uiam.core.context.RequestContext
import net.uiam.core.service.protectedresource.ToolProviderResourcesChangedEvent
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * 清单同步运行面服务单测（UTIS v1 Task 6）。
 *
 * 直构造 [ToolProviderRuntimeService]；`ToolProviderRepository` / `ITenantPermissionService` /
 * `ApplicationEventPublisher` 用 mockito-kotlin mock（Kotlin 非空参数必须走 mockito-kotlin
 * matcher）。用 `thenAnswer` 在 mock 内维护 name → [ToolProviderRepository.ManagedToolRow]
 * 的内存表，模拟仓储行为以钉住幂等语义：
 *
 * - 工具 upsert 幂等（首推 created、复推 updated，manifest_hash 不变）；
 * - stale 只覆盖清单消失的托管工具，`status` 永不动；
 * - `risk_level` 只严不宽、`status` 永不被清单改写；
 * - 白名单外的提供方 fail-closed；
 * - 权限码只创建、绝不更新；
 * - 末尾必发 [ToolProviderResourcesChangedEvent]（OIDC 动态登记缓存失效源）。
 *
 * @author UIAM Team
 */
class ToolProviderManifestSyncTest {

    private val repository = mock<ToolProviderRepository>()
    private val tenantPermissionService = mock<ITenantPermissionService>()
    private val eventPublisher = mock<ApplicationEventPublisher>()
    private val orgMemberResolveQuery = mock<OrgMemberResolveQuery>()

    private lateinit var service: ToolProviderRuntimeService

    @BeforeEach
    fun setUp() {
        reset(repository, tenantPermissionService, eventPublisher, orgMemberResolveQuery)
        service = ToolProviderRuntimeService(repository, tenantPermissionService, eventPublisher, orgMemberResolveQuery)
        RequestContext.setTenant(1L, "tenant-one")
        RequestContext.setUserId(100L)
    }

    @AfterEach
    fun tearDown() {
        RequestContext.clear()
    }

    // ================================ 公共桩 ================================

    /** guard 解析出的 policy：enabled=true、allowManifestSync=true、白名单含 acme。 */
    private fun policy(
        allowedProviderCodes: Set<String> = setOf("acme"),
        acceptedResourceIndicators: Set<String> = emptySet(),
    ): ToolPepPolicy = ToolPepPolicy(
        enabled = true,
        allowedProviderCodes = allowedProviderCodes,
        allowManifestSync = true,
        allowPdpDelegatedCheck = true,
        allowOutboundTokenBroker = false,
        acceptedResourceIndicators = acceptedResourceIndicators,
    )

    private fun providerRecord(status: Int = 1, resourceIndicator: String? = INDICATOR): ToolProviderRecord =
        ToolProviderRecord(
            id = 10L,
            uuid = "prov-uuid-10",
            tenantId = 1L,
            spaceId = 200L,
            code = "acme",
            displayName = "Acme",
            providerType = "legacy_bridge",
            resourceIndicator = resourceIndicator,
            status = status,
        )

    private fun manifest(
        toolNames: List<String> = DEFAULT_TOOL_NAMES,
        riskLevels: Map<String, String> = emptyMap(),
        displayName: String = "Acme Connector",
        inputSchemaOrder: List<String> = listOf("a", "b"),
    ): ToolProviderManifestReq = ToolProviderManifestReq(
        schemaVersion = "utis/1.0",
        providerType = "legacy_bridge",
        displayName = displayName,
        resourceIndicator = INDICATOR,
        spaceCode = "default",
        permissions = listOf(
            ManifestPermission(code = "crm.contact.read", name = "读取联系人", group = "crm"),
            ManifestPermission(code = "crm.deal.move", name = "推进商机组", group = "crm"),
        ),
        tools = toolNames.map { name ->
            ManifestTool(
                name = name,
                localName = "local_$name",
                displayName = name,
                description = "$name 工具",
                category = "crm",
                riskLevel = riskLevels[name] ?: "read",
                requiredPermission = "crm.$name:execute",
                dataClassification = "S2",
                inputSchema = LinkedHashMap<String, Any?>().apply {
                    // 内容固定（a→1, b→2），仅插入顺序随 inputSchemaOrder 变化（键序无关 hash 用）
                    inputSchemaOrder.forEach { key -> put(key, if (key == "a") 1 else 2) }
                },
            )
        },
    )

    /**
     * 内存工具表：`findManagedToolByName` / `findManagedToolsByProviderId` / insert / update /
     * markStale 全部 thenAnswer 到同一张 map，模拟仓储行为（插入即登记、更新即覆盖、stale 改行）。
     */
    private fun stubInMemoryToolTable(): MutableMap<String, ToolProviderRepository.ManagedToolRow> {
        val tools = mutableMapOf<String, ToolProviderRepository.ManagedToolRow>()
        // mock 的仓储不产雪花 id：给插入行发递增 id，保证 stale 按 id 定位不串行
        val idSequence = java.util.concurrent.atomic.AtomicLong(100L)
        whenever(repository.nextId()).thenAnswer { idSequence.incrementAndGet() }

        whenever(repository.insertManagedTool(any())).thenAnswer { invocation ->
            val row = invocation.getArgument<ToolProviderRepository.ManagedToolRow>(0)
            tools[row.name!!] = row
            Unit
        }
        whenever(repository.updateManagedToolMetadata(any())).thenAnswer { invocation ->
            val row = invocation.getArgument<ToolProviderRepository.ManagedToolRow>(0)
            tools[row.name!!] = row
            Unit
        }
        whenever(repository.findManagedToolByName(eq(1L), any())).thenAnswer { invocation ->
            tools[invocation.getArgument<String>(1)]
        }
        whenever(repository.findManagedToolsByProviderId(eq(1L), eq(10L))).thenAnswer {
            tools.values.filter { it.providerId == 10L }.toList()
        }
        whenever(repository.markToolStale(eq(1L), any(), any())).thenAnswer { invocation ->
            val toolId = invocation.getArgument<Long>(1)
            tools.values.firstOrNull { it.id == toolId }?.let { it.syncStatus = SYNC_STALE }
            Unit
        }
        return tools
    }

    private fun stubProviderHappyPath(status: Int = 1, resourceIndicator: String? = INDICATOR) {
        whenever(repository.findByCode(1L, "acme")).thenReturn(providerRecord(status, resourceIndicator))
        whenever(repository.resolveSpaceIdByCode(1L, "default")).thenReturn(200L)
    }

    /**
     * 权限查存根（按服务真实调用形态 `pageByFilter(tenantId, spaceId, null, code, null, 1, 50)`）。
     * 注意 mockito-kotlin `any()` 不匹配 null 实参（Mockito 5 语义），可空位必须显式
     * `isNull()`（eq/isNull 组合已经探针验证可匹配）。
     */
    private fun stubPermissionLookup(byCode: (String) -> PageResult<PermissionResp>) {
        whenever(
            tenantPermissionService.pageByFilter(eq(1L), eq(200L), isNull(), any(), isNull(), eq(1L), eq(50L))
        ).thenAnswer { invocation -> byCode(invocation.getArgument<String>(3)) }
    }

    // ================================ 用例 ================================

    @Test
    fun `manifest sync is idempotent on tools`() {
        stubProviderHappyPath()
        val tools = stubInMemoryToolTable()
        stubPermissionLookup { PageResult.of(emptyList<PermissionResp>(), 0L, 1L, 50L) }

        // 首次推送 4 个工具 → 全部 created
        val first = service.syncManifest(1L, policy(), "acme", manifest())
        assertEquals(4L, first.toolsCreated)
        assertEquals(0L, first.toolsUpdated)
        assertEquals(0L, first.toolsMarkedStale)
        assertEquals("prov-uuid-10", first.providerUuid)
        assertEquals(4, tools.size)
        val firstHash = first.manifestHash

        // 同一清单再推 → created=0 updated=4 stale=0，manifest_hash 相同（幂等）
        val second = service.syncManifest(1L, policy(), "acme", manifest())
        assertEquals(0L, second.toolsCreated)
        assertEquals(4L, second.toolsUpdated)
        assertEquals(0L, second.toolsMarkedStale)
        assertEquals(firstHash, second.manifestHash)

        // 提供方行回写：display_name/provider_type/manifest_hash/last_synced_at 落 updateManifestSyncState
        val providerCaptor = argumentCaptor<ToolProviderRecord>()
        verify(repository, times(2)).updateManifestSyncState(providerCaptor.capture())
        providerCaptor.allValues.forEach { record ->
            assertEquals("Acme Connector", record.displayName)
            assertEquals("legacy_bridge", record.providerType)
            assertEquals(INDICATOR, record.resourceIndicator)
            assertEquals(firstHash, record.manifestHash)
            assertNotNull(record.lastSyncedAt)
        }
    }

    @Test
    fun `stale marking covers removed tools only`() {
        stubProviderHappyPath()
        val tools = stubInMemoryToolTable()
        stubPermissionLookup { PageResult.of(emptyList<PermissionResp>(), 0L, 1L, 50L) }

        service.syncManifest(1L, policy(), "acme", manifest())
        assertEquals(4, tools.size)
        tools.values.forEach {
            assertEquals(SYNC_ACTIVE, it.syncStatus)
            assertEquals(1, it.status)
        }

        // 二次清单删除 crm.export.egress → 仅该工具置 stale，其余不动
        val kept = DEFAULT_TOOL_NAMES - "crm.export.egress"
        val second = service.syncManifest(1L, policy(), "acme", manifest(toolNames = kept.toList()))
        assertEquals(1L, second.toolsMarkedStale)

        val staleRow = tools["crm.export.egress"]!!
        assertEquals(SYNC_STALE, staleRow.syncStatus)
        assertEquals(1, staleRow.status, "stale 只改 sync_status，绝不动 status")
        tools.filterKeys { it != "crm.export.egress" }.values.forEach {
            assertEquals(SYNC_ACTIVE, it.syncStatus)
        }
    }

    @Test
    fun `sync never overwrites status or loosens risk level`() {
        stubProviderHappyPath()
        val tools = stubInMemoryToolTable()
        stubPermissionLookup { PageResult.of(emptyList<PermissionResp>(), 0L, 1L, 50L) }

        // 存量 4 行：管理员已禁用第一行（status=0）且风险已收紧到 write
        DEFAULT_TOOL_NAMES.forEachIndexed { index, name ->
            tools[name] = ToolProviderRepository.ManagedToolRow(
                id = 99L + index,
                uuid = "tool-uuid-$index",
                tenantId = 1L,
                spaceId = 200L,
                name = name,
                providerId = 10L,
                riskLevel = if (name == "crm.contact.read") "write" else "read",
                syncStatus = SYNC_ACTIVE,
                status = if (name == "crm.contact.read") 0 else 1,
            )
        }

        // 清单给 read（更宽）→ 行仍 status=0、risk_level=write；元数据更新计入 updated
        val resp = service.syncManifest(1L, policy(), "acme", manifest())
        assertEquals(0L, resp.toolsCreated)
        assertEquals(4L, resp.toolsUpdated)

        val row = tools["crm.contact.read"]!!
        assertEquals(0, row.status, "清单同步绝不动 status")
        assertEquals("write", row.riskLevel, "risk_level 只严不宽：read 不得放宽 write")
        assertEquals(SYNC_ACTIVE, row.syncStatus)
    }

    @Test
    fun `sync tightens risk level when manifest declares higher risk`() {
        stubProviderHappyPath()
        val tools = stubInMemoryToolTable()
        stubPermissionLookup { PageResult.of(emptyList<PermissionResp>(), 0L, 1L, 50L) }

        tools["crm.contact.read"] = ToolProviderRepository.ManagedToolRow(
            id = 99L,
            uuid = "tool-uuid-99",
            tenantId = 1L,
            spaceId = 200L,
            name = "crm.contact.read",
            providerId = 10L,
            riskLevel = "read",
            syncStatus = SYNC_ACTIVE,
            status = 1,
        )

        // 清单给 destructive（更严）→ 行风险收紧到 destructive
        service.syncManifest(
            1L,
            policy(),
            "acme",
            manifest(riskLevels = mapOf("crm.contact.read" to "destructive")),
        )
        assertEquals("destructive", tools["crm.contact.read"]!!.riskLevel, "risk_level 只严不宽：destructive 必须收紧")
    }

    @Test
    fun `cross provider tool takeover is rejected`() {
        stubProviderHappyPath()
        val tools = stubInMemoryToolTable()
        stubPermissionLookup { PageResult.of(emptyList<PermissionResp>(), 0L, 1L, 50L) }

        // 存量行归属提供方 99（id≠10）→ 借清单抢名/改元数据必须 VALIDATION_ERROR 拒绝
        tools["crm.contact.read"] = ToolProviderRepository.ManagedToolRow(
            id = 77L,
            uuid = "tool-uuid-77",
            tenantId = 1L,
            spaceId = 200L,
            name = "crm.contact.read",
            providerId = 99L,
            handlerType = "EXTERNAL_PEP",
            riskLevel = "read",
            syncStatus = SYNC_ACTIVE,
            status = 1,
        )

        assertThrowsProblem {
            service.syncManifest(1L, policy(), "acme", manifest())
        }

        // 什么都不写、不发事件（updateManifestSyncState 在工具 upsert 之前已执行，
        // 属同步前置写入，由事务回滚兜底，不在本断言域）
        verify(repository, never()).insertManagedTool(any())
        verify(repository, never()).updateManagedToolMetadata(any())
        verify(repository, never()).markToolStale(any(), any(), any())
        verify(eventPublisher, never()).publishEvent(any<ToolProviderResourcesChangedEvent>())
    }

    @Test
    fun `soft-deleted or foreign-tenant rows are invisible to the manifest lookup so sync inserts fresh rows`() {
        stubProviderHappyPath()
        stubPermissionLookup { PageResult.of(emptyList<PermissionResp>(), 0L, 1L, 50L) }

        // 仓储契约：findManagedToolByName 只回「未软删 + 本租户」行——软删/他租户的同名行
        // 对清单同步不可见，按「不存在」插入新行（非碰撞、非改写他行）。此处模拟该过滤：
        // 同名行在库但不可见（lookup 恒 null）→ 全部 4 工具走 created，绝不走 update。
        whenever(repository.findManagedToolByName(eq(1L), any())).thenReturn(null)
        whenever(repository.findManagedToolsByProviderId(eq(1L), eq(10L))).thenReturn(emptyList())

        val resp = service.syncManifest(1L, policy(), "acme", manifest())
        assertEquals(4L, resp.toolsCreated, "不可见行不得计为碰撞，按新行插入")
        assertEquals(0L, resp.toolsUpdated)
        verify(repository, never()).updateManagedToolMetadata(any())
    }

    @Test
    fun `adopting an unmanaged external pep tool row succeeds`() {
        stubProviderHappyPath()
        val tools = stubInMemoryToolTable()
        stubPermissionLookup { PageResult.of(emptyList<PermissionResp>(), 0L, 1L, 50L) }

        // 合法收养场景：provider_id 出现前登记的外部 PEP 行（EXTERNAL_PEP + provider_id 空）
        tools["crm.contact.read"] = ToolProviderRepository.ManagedToolRow(
            id = 55L,
            uuid = "tool-uuid-55",
            tenantId = 1L,
            spaceId = 200L,
            name = "crm.contact.read",
            providerId = null,
            handlerType = "EXTERNAL_PEP",
            riskLevel = "read",
            syncStatus = SYNC_ACTIVE,
            status = 1,
        )

        val resp = service.syncManifest(1L, policy(), "acme", manifest())
        assertEquals(3L, resp.toolsCreated)
        assertEquals(1L, resp.toolsUpdated, "合法收养计入 updated")

        val row = tools["crm.contact.read"]!!
        assertEquals(10L, row.providerId, "收养后归属本提供方")
        assertEquals("crm.crm.contact.read:execute", row.requiredPermission, "收养按清单回填清单元数据")
    }

    @Test
    fun `adopting a tool row with a different handler type is rejected`() {
        stubProviderHappyPath()
        val tools = stubInMemoryToolTable()
        stubPermissionLookup { PageResult.of(emptyList<PermissionResp>(), 0L, 1L, 50L) }

        // 未纳管行 handler_type=INTERNAL_BEAN（本地手工工具）：借清单收养会覆写
        // required_permission 造成降权 → fail-closed 拒绝（只允许收养 EXTERNAL_PEP 形态）
        tools["crm.contact.read"] = ToolProviderRepository.ManagedToolRow(
            id = 56L,
            uuid = "tool-uuid-56",
            tenantId = 1L,
            spaceId = 200L,
            name = "crm.contact.read",
            providerId = null,
            handlerType = "INTERNAL_BEAN",
            riskLevel = "read",
            syncStatus = SYNC_ACTIVE,
            status = 1,
        )

        assertThrowsProblem {
            service.syncManifest(1L, policy(), "acme", manifest())
        }
        verify(repository, never()).insertManagedTool(any())
        verify(repository, never()).updateManagedToolMetadata(any())
        verify(repository, never()).markToolStale(any(), any(), any())
        verify(eventPublisher, never()).publishEvent(any<ToolProviderResourcesChangedEvent>())
    }

    @Test
    fun `unknown stored risk level is never loosened by the manifest`() {
        stubProviderHappyPath()
        val tools = stubInMemoryToolTable()
        stubPermissionLookup { PageResult.of(emptyList<PermissionResp>(), 0L, 1L, 50L) }

        // 存量 risk_level 是秩表外值（如 approval_required，迁移备注允许的存量值）：
        // 清单给 read（秩表内、更宽）→ 保持存量值，绝不放宽
        tools["crm.contact.read"] = ToolProviderRepository.ManagedToolRow(
            id = 57L,
            uuid = "tool-uuid-57",
            tenantId = 1L,
            spaceId = 200L,
            name = "crm.contact.read",
            providerId = 10L,
            riskLevel = "approval_required",
            syncStatus = SYNC_ACTIVE,
            status = 1,
        )

        val resp = service.syncManifest(1L, policy(), "acme", manifest())
        assertEquals(3L, resp.toolsCreated)
        assertEquals(1L, resp.toolsUpdated, "未知存量风险值只影响该行合并，元数据更新照常")
        assertEquals(
            "approval_required",
            tools["crm.contact.read"]!!.riskLevel,
            "秩表外存量 risk_level 必须保持原值（保持从严），不得被清单值覆盖",
        )
    }

    @Test
    fun `caller outside allowed_provider_codes is rejected`() {
        stubProviderHappyPath()
        stubInMemoryToolTable()

        // 白名单只有 feishu，sync acme → fail-closed
        assertThrowsProblem {
            service.syncManifest(1L, policy(allowedProviderCodes = setOf("feishu")), "acme", manifest())
        }

        // 未触达提供方行、未写任何工具、未发事件
        verify(repository, never()).findByCode(any(), any())
        verify(repository, never()).insertManagedTool(any())
        verify(eventPublisher, never()).publishEvent(any<ToolProviderResourcesChangedEvent>())
    }

    @Test
    fun `manifest hash changes when payload changes and event is published`() {
        stubProviderHappyPath()
        stubInMemoryToolTable()
        stubPermissionLookup { PageResult.of(emptyList<PermissionResp>(), 0L, 1L, 50L) }

        val first = service.syncManifest(1L, policy(), "acme", manifest())
        val changed = service.syncManifest(1L, policy(), "acme", manifest(displayName = "Acme Connector v2"))
        assertNotEquals(first.manifestHash, changed.manifestHash, "payload 变化必须改变 manifest_hash")

        // 规范化：input_schema 键序不同 → 同一 hash（排序键规范化，与键序无关）
        val reordered = service.syncManifest(
            1L,
            policy(),
            "acme",
            manifest(inputSchemaOrder = listOf("b", "a")),
        )
        assertEquals(first.manifestHash, reordered.manifestHash, "键序不同但内容相同的清单必须产生相同 hash")

        // 每次同步末尾发布资源变更事件，租户取自已验签 JWT 侧传入的 tenantId
        val eventCaptor = argumentCaptor<ToolProviderResourcesChangedEvent>()
        verify(eventPublisher, times(3)).publishEvent(eventCaptor.capture())
        eventCaptor.allValues.forEach { assertEquals(1L, it.tenantId) }
    }

    @Test
    fun `permission codes are created but never updated`() {
        stubProviderHappyPath()
        stubInMemoryToolTable()

        // crm.contact.read 已存在（pageByFilter 按关键词命中后需精确匹配 code）；
        // crm.deal.move 缺失 → 仅创建缺失项
        stubPermissionLookup { q ->
            if (q.contains("crm.contact.read")) {
                PageResult.of(listOf(PermissionResp(code = "crm.contact.read", name = "读取联系人")), 1L, 1L, 50L)
            } else {
                PageResult.of(emptyList<PermissionResp>(), 0L, 1L, 50L)
            }
        }

        val resp = service.syncManifest(1L, policy(), "acme", manifest())
        assertEquals(2L, resp.permissionsSynced)

        argumentCaptor<net.uiam.authz.domain.req.PermissionCreateReq>().apply {
            verify(tenantPermissionService, times(1)).createTenantPermission(capture())
            assertEquals("crm.deal.move", firstValue.code)
        }
        verify(tenantPermissionService, never()).updateTenantPermission(any(), any())
    }

    @Test
    fun `resource indicator mismatch and disabled provider fail closed`() {
        stubProviderHappyPath(resourceIndicator = "https://other.example.com/acme")
        stubInMemoryToolTable()

        // resource_indicator 与库内绑定不一致 → VALIDATION fail-closed
        assertThrowsProblem {
            service.syncManifest(1L, policy(), "acme", manifest())
        }
        verify(repository, never()).insertManagedTool(any())
        verify(eventPublisher, never()).publishEvent(any<ToolProviderResourcesChangedEvent>())

        // 停用提供方 → 不可同步
        whenever(repository.findByCode(1L, "acme")).thenReturn(providerRecord(status = 0))
        whenever(repository.resolveSpaceIdByCode(1L, "default")).thenReturn(200L)
        assertThrowsProblem {
            service.syncManifest(1L, policy(), "acme", manifest())
        }
    }

    @Test
    fun `accepted_resource_indicators whitelist rejects foreign indicator`() {
        stubProviderHappyPath()
        stubInMemoryToolTable()

        // policy 收紧了可接受的 resource indicator 白名单，清单声明不在白名单内 → 拒绝
        assertThrowsProblem {
            service.syncManifest(
                1L,
                policy(acceptedResourceIndicators = setOf("https://tools.example.com/other")),
                "acme",
                manifest(),
            )
        }
        verify(repository, never()).insertManagedTool(any())
        verify(eventPublisher, never()).publishEvent(any<ToolProviderResourcesChangedEvent>())
    }

    private fun assertThrowsProblem(block: () -> Unit): ProblemException {
        val ex = runCatching { block() }.exceptionOrNull()
        assertTrue(ex is ProblemException, "期望 ProblemException，实际: $ex")
        return ex as ProblemException
    }

    companion object {
        private const val INDICATOR = "https://tools.example.com/acme"
        private const val SYNC_ACTIVE = "active"
        private const val SYNC_STALE = "stale"
        private val DEFAULT_TOOL_NAMES = listOf(
            "crm.contact.read",
            "crm.contact.write",
            "crm.deal.move",
            "crm.export.egress",
        )
    }
}
