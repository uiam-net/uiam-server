package net.uiam.bridge.sync

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.mockito.kotlin.any
import org.mockito.kotlin.anyOrNull
import org.mockito.kotlin.argThat
import org.mockito.kotlin.eq
import org.springframework.transaction.PlatformTransactionManager
import org.springframework.transaction.TransactionStatus
import org.springframework.transaction.support.TransactionTemplate
import net.uiam.bridge.service.IBridgeSyncTaskService
import net.uiam.bridge.domain.req.BridgeSyncBatchReq
import net.uiam.core.bridge.BridgeSyncContext
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.IdentitySourceEntity
import net.uiam.core.domain.entity.TenantEntity
import net.uiam.core.domain.enums.bridge.BridgeEntityType
import net.uiam.core.domain.enums.bridge.SovereigntyMode
import net.uiam.core.repository.IdentitySourceRepository
import net.uiam.core.repository.TenantRepository
import tech.zhenbei.unilibs.rest.problem.ProblemException
import tools.jackson.databind.json.JsonMapper
import kotlin.test.AfterTest

/**
 * BridgeSyncService 批次编排单测（handler 用 mock）：
 *
 * - uiam_master 拒批（sovereignty_already_uiam_master）；
 * - 单批 > 500 条 validation_error；
 * - 失败条目不中断批次，按 index/external_id/code/message 上报；
 * - 每个条目都在 BridgeSyncContext.withSource + 源租户上下文内执行；
 * - accepted_cursor 盖写 sync_cursors[entity_type]，null 游标保持原值，last_synced_at 总是落库；
 * - counts 按处理结果计数；ORG/USER 批次结尾跑 OrgRefRepair.repair，ROLE 批次不跑。
 *
 * @author UIAM Team
 */
class BridgeSyncServiceTest {

    private val txManager = mock(PlatformTransactionManager::class.java)
    private val tenantRepository = mock(TenantRepository::class.java)
    private val orgHandler = mock(BridgeEntitySyncHandler::class.java)
    private val roleHandler = mock(BridgeEntitySyncHandler::class.java)
    private val identitySourceRepository = mock(IdentitySourceRepository::class.java)
    private val orgRefRepair = mock(OrgRefRepair::class.java)
    private val syncTaskService = mock(IBridgeSyncTaskService::class.java)

    private val runner = BridgeSyncRunner(txManager, tenantRepository)

    private val service = BridgeSyncService(
        runner,
        listOf(orgHandler, roleHandler),
        identitySourceRepository,
        orgRefRepair,
        syncTaskService,
    )

    private val mapper = JsonMapper.builder().findAndAddModules().build()

    init {
        RequestContext.clear()
        // Spring 7 TransactionCallback 参数带 @NonNull：mock 的事务管理器须返回非 null status
        `when`(txManager.getTransaction(any())).thenReturn(mock(TransactionStatus::class.java))
        `when`(tenantRepository.findTenantById(1L)).thenReturn(TenantEntity(id = 1L, code = "acme", name = "Acme"))
    }

    @AfterTest
    fun cleanup() {
        RequestContext.clear()
    }

    private fun source(
        sovereigntyMode: SovereigntyMode = SovereigntyMode.ERP_MASTER,
        syncCursors: String? = null,
    ) = IdentitySourceEntity(
        id = 1L,
        uuid = "01980000-0000-7000-8000-00000000aa01",
        tenantId = 1L,
        name = "老 ERP",
        code = "legacy-erp",
        type = IdentitySourceRepository.SOURCE_TYPE_SIDECAR,
        status = 1,
        spaceId = 9L,
        sovereigntyMode = sovereigntyMode,
        syncCursors = syncCursors,
    )

    private fun item(externalId: String = "ext-1") =
        mapOf<String, Any?>("external_id" to externalId, "code" to "org-1", "name" to "组织一")

    private fun req(
        entityType: BridgeEntityType = BridgeEntityType.ORG,
        nextCursor: String? = "c-next",
        items: List<Map<String, Any?>> = listOf(item()),
        syncTaskUuid: String? = null,
    ) = BridgeSyncBatchReq(
        syncTaskUuid = syncTaskUuid,
        entityType = entityType,
        nextCursor = nextCursor,
        items = items,
    )

    private fun stubHandler(type: BridgeEntityType) {
        val handler = if (type == BridgeEntityType.ORG) orgHandler else roleHandler
        `when`(handler.entityType).thenReturn(type)
    }

    // ================================ 批次级校验 ================================

    @Test
    fun `uiam_master rejects the batch with 409 sovereignty_already_uiam_master`() {
        stubHandler(BridgeEntityType.ORG)

        val ex = assertThrows<ProblemException> {
            service.applyBatch(source(sovereigntyMode = SovereigntyMode.UIAM_MASTER), req())
        }

        assertEquals("sovereignty_already_uiam_master", ex.code)
        verify(syncTaskService, never()).attachBatch(any(), anyOrNull())
        verify(orgHandler, never()).upsert(any(), any())
    }

    @Test
    fun `more than 500 items fails validation`() {
        stubHandler(BridgeEntityType.ORG)
        val items = (1..501).map { item("ext-$it") }

        val ex = assertThrows<ProblemException> { service.applyBatch(source(), req(items = items)) }

        assertEquals("validation_error", ex.code)
        assertEquals("单批条目数不能超过 500", ex.message)
    }

    // ================================ 条目执行 ================================

    @Test
    fun `failed items do not abort the batch and are reported with index and code`() {
        stubHandler(BridgeEntityType.ORG)
        `when`(orgHandler.upsert(eq(source()), any())).thenAnswer { invocation ->
            @Suppress("UNCHECKED_CAST")
            val item = invocation.getArgument<Map<String, Any?>>(1)
            if (item["external_id"] == "boom") throw ProblemException("validation_error", detail = "字段非法")
            BridgeUpsertOutcome.CREATED
        }

        val resp = service.applyBatch(source(), req(items = listOf(item("a"), item("boom"), item("c"))))

        assertEquals(2, resp.counts.created)
        assertEquals(1, resp.counts.failed)
        val failure = resp.failed.single()
        assertEquals(1, failure.index)
        assertEquals("boom", failure.externalId)
        assertEquals("validation_error", failure.code)
        assertEquals("字段非法", failure.message)
    }

    @Test
    fun `every item runs inside the sync context and the source tenant`() {
        stubHandler(BridgeEntityType.ORG)
        val seen = mutableListOf<Pair<Long?, Long?>>()
        `when`(orgHandler.upsert(any(), any())).thenAnswer {
            seen += BridgeSyncContext.currentSourceId() to RequestContext.getTenantId()
            BridgeUpsertOutcome.UPDATED
        }

        val resp = service.applyBatch(source(), req(items = listOf(item("a"), item("b"))))

        assertEquals(listOf(1L to 1L, 1L to 1L), seen)
        assertEquals(2, resp.counts.updated)
    }

    @Test
    fun `counts reflect handler outcomes`() {
        stubHandler(BridgeEntityType.ORG)
        val outcomes = listOf(
            BridgeUpsertOutcome.CREATED,
            BridgeUpsertOutcome.UPDATED,
            BridgeUpsertOutcome.UNCHANGED,
            BridgeUpsertOutcome.SKIPPED_CLAIMED,
        )
        // 按条目序号映射结果，末条目抛非 ProblemException（→ internal_error）
        `when`(orgHandler.upsert(any(), any())).thenAnswer { invocation ->
            @Suppress("UNCHECKED_CAST")
            val item = invocation.getArgument<Map<String, Any?>>(1)
            val index = item["external_id"]?.toString()?.removePrefix("ext-")?.toIntOrNull() ?: 0
            if (index == 4) throw IllegalStateException("boom")
            outcomes[index]
        }

        val items = (0..4).map { item("ext-$it") }
        val resp = service.applyBatch(source(), req(items = items))

        assertEquals(1, resp.counts.created)
        assertEquals(1, resp.counts.updated)
        assertEquals(1, resp.counts.unchanged)
        assertEquals(1, resp.counts.skippedClaimed)
        assertEquals(1, resp.counts.failed)
        assertEquals("internal_error", resp.failed.single().code)
        assertEquals("同步失败", resp.failed.single().message)
    }

    // ================================ 游标与簿记 ================================

    @Test
    fun `accepted_cursor is persisted into sync_cursors and null leaves it unchanged`() {
        stubHandler(BridgeEntityType.ORG)
        `when`(orgHandler.upsert(any(), any())).thenReturn(BridgeUpsertOutcome.CREATED)

        // 非 null 游标：盖写 sync_cursors[org]，其他实体族游标保留
        service.applyBatch(source(syncCursors = """{"user":"c-user"}"""), req(nextCursor = "c-org-next"))
        verify(identitySourceRepository).updateSyncState(
            eq(1L),
            argThat { cursors: String? ->
                cursors != null && parseCursors(cursors) == mapOf("user" to "c-user", "org" to "c-org-next")
            },
            argThat { syncedAt: java.time.OffsetDateTime? -> syncedAt != null },
        )

        // null 游标：sync_cursors 原样保留，last_synced_at 仍然推进
        service.applyBatch(source(syncCursors = """{"org":"c-keep"}"""), req(nextCursor = null))
        verify(identitySourceRepository).updateSyncState(
            eq(1L),
            argThat { cursors: String? -> cursors != null && parseCursors(cursors) == mapOf("org" to "c-keep") },
            argThat { syncedAt: java.time.OffsetDateTime? -> syncedAt != null },
        )
    }

    @Suppress("UNCHECKED_CAST")
    private fun parseCursors(raw: String): Map<String, Any?> =
        mapper.readValue(raw, Map::class.java) as Map<String, Any?>

    @Test
    fun `batch bookkeeping attaches the task merges counts and repairs org batches only`() {
        stubHandler(BridgeEntityType.ORG)
        `when`(orgHandler.upsert(any(), any())).thenReturn(BridgeUpsertOutcome.CREATED)

        val src = source()
        service.applyBatch(src, req(syncTaskUuid = "task-uuid-1"))

        val order = org.mockito.Mockito.inOrder(syncTaskService, orgRefRepair)
        order.verify(syncTaskService).attachBatch(src, "task-uuid-1")
        order.verify(orgRefRepair).repair(src)
        order.verify(syncTaskService).mergeCounts(
            eq(src),
            eq("task-uuid-1"),
            eq(BridgeEntityType.ORG),
            argThat { counts -> counts["created"] == 1 && counts.getValue("failed") == 0 },
        )

        // ROLE 批次：不跑 org 修复
        stubHandler(BridgeEntityType.ROLE)
        `when`(roleHandler.upsert(any(), any())).thenReturn(BridgeUpsertOutcome.CREATED)
        service.applyBatch(src, req(entityType = BridgeEntityType.ROLE, items = listOf(mapOf("external_id" to "r1"))))
        verify(orgRefRepair, org.mockito.Mockito.times(1)).repair(src)
    }

    @Test
    fun `handler outcome is mapped for the requested entity type only`() {
        stubHandler(BridgeEntityType.ORG)
        stubHandler(BridgeEntityType.ROLE)
        `when`(roleHandler.upsert(any(), any())).thenReturn(BridgeUpsertOutcome.SKIPPED_CLAIMED)

        val resp = service.applyBatch(source(), req(entityType = BridgeEntityType.ROLE, items = listOf(mapOf("external_id" to "r1"))))

        assertEquals(BridgeEntityType.ROLE, resp.entityType)
        assertEquals(1, resp.counts.skippedClaimed)
        assertTrue(resp.failed.isEmpty())
        verify(orgHandler, never()).upsert(any(), any())
    }
}
