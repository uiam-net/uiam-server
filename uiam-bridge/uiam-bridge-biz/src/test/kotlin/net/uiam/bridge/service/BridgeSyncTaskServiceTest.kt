package net.uiam.bridge.service

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.ArgumentMatchers.anyLong
import org.mockito.Mockito.inOrder
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.springframework.context.ApplicationEventPublisher
import org.mockito.kotlin.any
import org.mockito.kotlin.anyOrNull
import org.mockito.kotlin.argThat
import org.mockito.kotlin.eq
import net.uiam.bridge.domain.enums.BridgeSyncTaskStatus
import net.uiam.bridge.domain.enums.BridgeSyncTriggerType
import net.uiam.bridge.domain.req.BridgeSyncTaskCompleteReq
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.IdentitySourceEntity
import net.uiam.core.domain.entity.IdentitySourceSyncTaskEntity
import net.uiam.core.domain.enums.bridge.BridgeEntityType
import net.uiam.core.repository.IdentitySourceRepository
import net.uiam.core.repository.IdentitySourceSyncTaskRepository
import net.uiam.core.repository.MembershipRepository
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.rest.problem.ProblemException
import tools.jackson.databind.json.JsonMapper
import java.time.Duration
import java.time.OffsetDateTime
import kotlin.test.AfterTest

/**
 * BridgeSyncTaskService 单测（mockito-kotlin）：
 *
 * - createManual 先收割超时 pending 再插 pending/manual 任务行（不唤醒 Sidecar）；
 * - createFromSidecar 只接受 scheduled/startup（manual → validation_error）；
 * - attachBatch 把 pending 任务推到 running（started_at = now），uuid 缺失/未知/非本源/非 pending 均为容错 no-op；
 * - complete 拒绝非终态回执，落 status/合并 stats/finished_at/error_summary（截断 1000 字符）；
 * - expireStale 把超时 pending 收割为 failed + tunnel_offline（默认阈值 15 分钟）；
 * - get/pageBySource 只见本源任务（越源/未知 → resource_not_found）。
 *
 * @author UIAM Team
 */
class BridgeSyncTaskServiceTest {

    private val identitySourceRepository = mock(IdentitySourceRepository::class.java)
    private val syncTaskRepository = mock(IdentitySourceSyncTaskRepository::class.java)
    private val membershipRepository = mock(MembershipRepository::class.java)
    private val eventPublisher = mock(ApplicationEventPublisher::class.java)

    private val service: IBridgeSyncTaskService = BridgeSyncTaskService(
        identitySourceRepository,
        syncTaskRepository,
        membershipRepository,
        eventPublisher,
    )

    private val mapper = JsonMapper.builder().findAndAddModules().build()

    /** mockito 5 + Kotlin 下 ArgumentCaptor.capture() 有 null 检查限制，用列表捕获落库实体 */
    private val insertedTasks = mutableListOf<IdentitySourceSyncTaskEntity>()

    /** updateStats 的 stats_json 捕获 */
    private val statsJsonCaptor = mutableListOf<String>()

    init {
        RequestContext.clear()
    }

    @AfterTest
    fun cleanup() {
        RequestContext.clear()
    }

    private fun source(id: Long = 1L) = IdentitySourceEntity(
        id = id,
        uuid = "01980000-0000-7000-8000-00000000aa01",
        tenantId = 1L,
        name = "老 ERP",
        code = "legacy-erp",
        type = IdentitySourceRepository.SOURCE_TYPE_SIDECAR,
        status = 1,
        spaceId = 9L,
        sidecarApplicationId = 77L,
    )

    private fun task(
        id: Long = 501L,
        uuid: String = "task-uuid-1",
        sourceId: Long = 1L,
        status: String = "pending",
        triggerType: String = "manual",
        statsJson: String? = null,
    ) = IdentitySourceSyncTaskEntity(
        id = id,
        uuid = uuid,
        tenantId = 1L,
        sourceId = sourceId,
        triggerType = triggerType,
        status = status,
        statsJson = statsJson,
    )

    private fun stubInsert() {
        `when`(syncTaskRepository.insert(anyOrNull())).thenAnswer { invocation ->
            val entity = invocation.getArgument<IdentitySourceSyncTaskEntity>(0)
            insertedTasks += entity
            1
        }
    }

    private fun stubStatsCapture() {
        `when`(syncTaskRepository.updateStats(anyLong(), any())).thenAnswer { invocation ->
            statsJsonCaptor += invocation.getArgument<String>(1)
            1
        }
    }

    // ================================ createManual ================================

    @Test
    fun `createManual inserts a pending manual task`() {
        `when`(identitySourceRepository.findByUuid("src-uuid-1")).thenReturn(source())
        `when`(syncTaskRepository.findPending(eq(1L), any())).thenReturn(emptyList())
        stubInsert()

        val resp = service.createManual("src-uuid-1")

        // 先 expireStale（findPending 收割）再插入：顺序锁定
        val order = inOrder(syncTaskRepository)
        order.verify(syncTaskRepository).findPending(eq(1L), any())
        order.verify(syncTaskRepository).insert(anyOrNull())

        assertEquals(1, insertedTasks.size)
        val entity = insertedTasks.single()
        assertEquals("manual", entity.triggerType)
        assertEquals("pending", entity.status)
        assertEquals(1L, entity.tenantId)
        assertEquals(1L, entity.sourceId)

        assertEquals(BridgeSyncTriggerType.MANUAL, resp.triggerType)
        assertEquals(BridgeSyncTaskStatus.PENDING, resp.status)
        // 不唤醒 Sidecar：本任务只落库（隧道唤醒由后续任务接线）
    }

    @Test
    fun `createManual of an unknown source fails with identity_source_not_found`() {
        `when`(identitySourceRepository.findByUuid("nope")).thenReturn(null)

        val ex = assertThrows<ProblemException> { service.createManual("nope") }
        assertEquals("identity_source_not_found", ex.code)
        verify(syncTaskRepository, never()).insert(anyOrNull())
    }

    @Test
    fun `createFromSidecar rejects the manual trigger with validation error`() {
        val ex = assertThrows<ProblemException> {
            service.createFromSidecar(source(), BridgeSyncTriggerType.MANUAL)
        }
        assertEquals("validation_error", ex.code)
        verify(syncTaskRepository, never()).insert(anyOrNull())
    }

    @Test
    fun `createFromSidecar accepts scheduled and startup triggers`() {
        stubInsert()
        val scheduled = service.createFromSidecar(source(), BridgeSyncTriggerType.SCHEDULED)
        val startup = service.createFromSidecar(source(), BridgeSyncTriggerType.STARTUP)

        assertEquals(BridgeSyncTriggerType.SCHEDULED, scheduled.triggerType)
        assertEquals(BridgeSyncTaskStatus.PENDING, scheduled.status)
        assertEquals(BridgeSyncTriggerType.STARTUP, startup.triggerType)
        assertEquals(2, insertedTasks.size)
        assertEquals(listOf("scheduled", "startup"), insertedTasks.map { it.triggerType })
        assertEquals(listOf("pending", "pending"), insertedTasks.map { it.status })
    }

    // ================================ attachBatch ================================

    @Test
    fun `attachBatch moves a pending task to running and is a no-op without task uuid`() {
        // 无任务语义：不查库
        service.attachBatch(source(), null)
        verify(syncTaskRepository, never()).findByUuid(any())

        // pending → running（started_at = now，finished_at 不盖写）
        `when`(syncTaskRepository.findByUuid("task-uuid-1")).thenReturn(task(status = "pending"))
        service.attachBatch(source(), "task-uuid-1")
        verify(syncTaskRepository).updateStatus(
            eq(501L),
            eq("running"),
            argThat { startedAt: OffsetDateTime? -> startedAt != null },
            argThat { finishedAt: OffsetDateTime? -> finishedAt == null },
        )
    }

    @Test
    fun `attachBatch is a tolerant no-op for unknown foreign or non pending tasks`() {
        // 未知 uuid：容错 no-op
        `when`(syncTaskRepository.findByUuid("unknown")).thenReturn(null)
        service.attachBatch(source(), "unknown")
        verify(syncTaskRepository, never()).updateStatus(anyLong(), any(), anyOrNull(), anyOrNull())

        // 他源任务：no-op
        `when`(syncTaskRepository.findByUuid("task-foreign")).thenReturn(task(uuid = "task-foreign", sourceId = 999L))
        service.attachBatch(source(), "task-foreign")
        verify(syncTaskRepository, never()).updateStatus(anyLong(), any(), anyOrNull(), anyOrNull())

        // 已 running（幂等重放）与终态：no-op
        `when`(syncTaskRepository.findByUuid("task-running")).thenReturn(task(uuid = "task-running", status = "running"))
        `when`(syncTaskRepository.findByUuid("task-done")).thenReturn(task(uuid = "task-done", status = "succeeded"))
        service.attachBatch(source(), "task-running")
        service.attachBatch(source(), "task-done")
        verify(syncTaskRepository, never()).updateStatus(anyLong(), any(), anyOrNull(), anyOrNull())
    }

    // ================================ mergeCounts ================================

    @Test
    fun `mergeCounts merges counters into a running task stats`() {
        `when`(syncTaskRepository.findByUuid("task-uuid-1")).thenReturn(
            task(status = "running", statsJson = """{"org":{"created":1}}"""),
        )
        stubStatsCapture()

        service.mergeCounts(source(), "task-uuid-1", BridgeEntityType.ORG, mapOf("created" to 2, "failed" to 1))

        @Suppress("UNCHECKED_CAST")
        val merged = mapper.readValue(statsJsonCaptor.single(), Map::class.java) as Map<String, Map<String, Any>>
        val org = merged.getValue("org")
        assertEquals(3, (org["created"] as Number).toInt(), "同族计数应累加 1 + 2")
        assertEquals(1, (org["failed"] as Number).toInt())
    }

    @Test
    fun `mergeCounts is a tolerant no-op for missing foreign or finished tasks`() {
        // 无任务语义：不查库
        service.mergeCounts(source(), null, BridgeEntityType.ORG, mapOf("created" to 1))
        verify(syncTaskRepository, never()).findByUuid(any())

        // 未知 uuid / 越源 / 非 running：一律容错 no-op
        `when`(syncTaskRepository.findByUuid("unknown")).thenReturn(null)
        service.mergeCounts(source(), "unknown", BridgeEntityType.ORG, mapOf("created" to 1))
        `when`(syncTaskRepository.findByUuid("task-foreign")).thenReturn(task(uuid = "task-foreign", sourceId = 999L))
        service.mergeCounts(source(), "task-foreign", BridgeEntityType.ORG, mapOf("created" to 1))
        `when`(syncTaskRepository.findByUuid("task-done")).thenReturn(task(uuid = "task-done", status = "succeeded"))
        service.mergeCounts(source(), "task-done", BridgeEntityType.ORG, mapOf("created" to 1))
        verify(syncTaskRepository, never()).updateStats(anyLong(), any())
    }

    // ================================ complete ================================

    @Test
    fun `complete stores status stats and finished_at`() {
        `when`(syncTaskRepository.findByUuid("task-uuid-1")).thenReturn(task(status = "running"))
        stubStatsCapture()

        val resp = service.complete(
            source(),
            "task-uuid-1",
            BridgeSyncTaskCompleteReq(
                status = BridgeSyncTaskStatus.SUCCEEDED,
                stats = mapOf("org" to mapOf("created" to 2, "updated" to 0)),
                errorSummary = "boom",
            ),
        )

        verify(syncTaskRepository).updateStatus(
            eq(501L),
            eq("succeeded"),
            argThat { startedAt: OffsetDateTime? -> startedAt == null },
            argThat { finishedAt: OffsetDateTime? -> finishedAt != null },
        )
        verify(syncTaskRepository).updateError(eq(501L), eq("boom"))
        assertEquals(BridgeSyncTaskStatus.SUCCEEDED, resp.status)
        assertEquals(2, resp.stats?.get("org")?.get("created"))
        assertNotNull(resp.finishedAt)
    }

    @Test
    fun `complete rejects non terminal statuses with validation error`() {
        `when`(syncTaskRepository.findByUuid("task-uuid-1")).thenReturn(task(status = "running"))

        assertEquals(
            "validation_error",
            assertThrows<ProblemException> {
                service.complete(source(), "task-uuid-1", BridgeSyncTaskCompleteReq(status = BridgeSyncTaskStatus.PENDING))
            }.code,
        )
        assertEquals(
            "validation_error",
            assertThrows<ProblemException> {
                service.complete(source(), "task-uuid-1", BridgeSyncTaskCompleteReq(status = BridgeSyncTaskStatus.RUNNING))
            }.code,
        )
        verify(syncTaskRepository, never()).updateStatus(anyLong(), any(), anyOrNull(), anyOrNull())
        verify(syncTaskRepository, never()).updateStats(anyLong(), any())
        verify(syncTaskRepository, never()).updateError(anyLong(), any())
    }

    @Test
    fun `stats are merged per entity type`() {
        `when`(syncTaskRepository.findByUuid("task-uuid-1")).thenReturn(
            task(status = "running", statsJson = """{"org":{"created":1,"updated":0}}"""),
        )
        stubStatsCapture()

        service.complete(
            source(),
            "task-uuid-1",
            BridgeSyncTaskCompleteReq(
                status = BridgeSyncTaskStatus.PARTIAL_FAILED,
                stats = mapOf(
                    "org" to mapOf("created" to 2, "failed" to 1),
                    "user" to mapOf("created" to 5),
                ),
            ),
        )

        @Suppress("UNCHECKED_CAST")
        val merged = mapper.readValue(statsJsonCaptor.single(), Map::class.java) as Map<String, Map<String, Any>>
        val org = merged.getValue("org")
        val user = merged.getValue("user")
        assertEquals(3, (org["created"] as Number).toInt(), "同族计数应累加 1 + 2")
        assertEquals(0, (org["updated"] as Number).toInt(), "未在回执中的既有计数应保留")
        assertEquals(1, (org["failed"] as Number).toInt())
        assertEquals(5, (user["created"] as Number).toInt())
    }

    @Test
    fun `error summary is truncated to 1000 characters`() {
        `when`(syncTaskRepository.findByUuid("task-uuid-1")).thenReturn(task(status = "running"))

        val longError = "x".repeat(1500)
        service.complete(
            source(),
            "task-uuid-1",
            BridgeSyncTaskCompleteReq(status = BridgeSyncTaskStatus.FAILED, errorSummary = longError),
        )

        verify(syncTaskRepository).updateError(eq(501L), eq("x".repeat(1000)))
    }

    // ================================ expireStale ================================

    @Test
    fun `expireStale fails pending tasks older than the threshold with error tunnel_offline`() {
        val stale = task(id = 601L, status = "pending", triggerType = "scheduled")
        `when`(syncTaskRepository.findPending(eq(1L), any())).thenReturn(listOf(stale))

        service.expireStale(1L)

        verify(syncTaskRepository).updateStatus(
            eq(601L),
            eq("failed"),
            argThat { startedAt: OffsetDateTime? -> startedAt == null },
            argThat { finishedAt: OffsetDateTime? -> finishedAt != null },
        )
        verify(syncTaskRepository).updateError(eq(601L), eq("tunnel_offline"))
    }

    @Test
    fun `expireStale default threshold is fifteen minutes`() {
        `when`(syncTaskRepository.findPending(eq(1L), any())).thenReturn(emptyList())

        service.expireStale(1L)

        val lower = OffsetDateTime.now().minus(Duration.ofMinutes(15)).minusSeconds(5)
        val upper = OffsetDateTime.now().minus(Duration.ofMinutes(15)).plusSeconds(5)
        verify(syncTaskRepository).findPending(
            eq(1L),
            argThat { createdBefore: OffsetDateTime? -> createdBefore != null && createdBefore.isAfter(lower) && createdBefore.isBefore(upper) },
        )
    }

    // ================================ get / pageBySource ================================

    @Test
    fun `get of a task from another source fails with resource_not_found`() {
        `when`(identitySourceRepository.findByUuid("src-uuid-1")).thenReturn(source())
        `when`(syncTaskRepository.findByUuid("task-uuid-1")).thenReturn(task(sourceId = 999L))

        val ex = assertThrows<ProblemException> { service.get("src-uuid-1", "task-uuid-1") }
        assertEquals("resource_not_found", ex.code)
    }

    @Test
    fun `get of an unknown task fails with resource_not_found`() {
        `when`(identitySourceRepository.findByUuid("src-uuid-1")).thenReturn(source())
        `when`(syncTaskRepository.findByUuid("nope")).thenReturn(null)

        val ex = assertThrows<ProblemException> { service.get("src-uuid-1", "nope") }
        assertEquals("resource_not_found", ex.code)
    }

    @Test
    fun `get returns the mapped resp with wire enums`() {
        `when`(identitySourceRepository.findByUuid("src-uuid-1")).thenReturn(source())
        `when`(syncTaskRepository.findByUuid("task-uuid-1")).thenReturn(
            task(status = "succeeded", triggerType = "startup"),
        )

        val resp = service.get("src-uuid-1", "task-uuid-1")
        assertEquals(BridgeSyncTriggerType.STARTUP, resp.triggerType)
        assertEquals(BridgeSyncTaskStatus.SUCCEEDED, resp.status)
        assertNull(resp.createdBy)
    }

    @Test
    fun `pageBySource maps entities and keeps the page envelope`() {
        `when`(identitySourceRepository.findByUuid("src-uuid-1")).thenReturn(source())
        `when`(syncTaskRepository.pageBySource(eq(1L), any(), eq(1L), eq(20L)))
            .thenReturn(PageResult.of(listOf(task()), 1L, 1L, 20L))

        val page = service.pageBySource("src-uuid-1", null, 1L, 20L)
        assertEquals(1, page.data.size)
        assertEquals(1L, page.pagination.total)
        assertEquals(BridgeSyncTriggerType.MANUAL, page.data.single().triggerType)
    }

    @Test
    fun `pageBySource of an unknown source fails with identity_source_not_found`() {
        `when`(identitySourceRepository.findByUuid("nope")).thenReturn(null)

        val ex = assertThrows<ProblemException> { service.pageBySource("nope", null, 1L, 20L) }
        assertEquals("identity_source_not_found", ex.code)
    }
}
