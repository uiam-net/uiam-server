package net.uiam.bridge.sync

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.Mockito.inOrder
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.mockito.kotlin.any
import org.mockito.kotlin.anyOrNull
import org.mockito.kotlin.argThat
import org.mockito.kotlin.argumentCaptor
import org.mockito.kotlin.eq
import org.mockito.kotlin.whenever
import org.springframework.context.ApplicationEventPublisher
import org.springframework.transaction.support.TransactionSynchronizationManager
import net.uiam.bridge.domain.enums.BridgeSyncTriggerType
import net.uiam.bridge.service.BridgeSyncTaskService
import net.uiam.bridge.service.IBridgeSyncTaskService
import net.uiam.bridge.tunnel.BridgeTunnelMethods.SYNC_TRIGGER_PULL
import net.uiam.bridge.tunnel.BridgeTunnelOnlineEvent
import net.uiam.bridge.tunnel.BridgeTunnelRpc
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.IdentitySourceEntity
import net.uiam.core.domain.entity.IdentitySourceSyncTaskEntity
import net.uiam.core.repository.IdentitySourceRepository
import net.uiam.core.repository.IdentitySourceSyncTaskRepository
import net.uiam.core.repository.MembershipRepository
import kotlin.test.AfterTest

/**
 * BridgeTunnelWakeUp 单测（mockito-kotlin，无 Spring 上下文）：
 *
 * - 隧道上线事件：先 expireStale 收割超时 pending，再把存活 pending 逐个以
 *   `sync.trigger_pull`（`{ sync_task_uuid, trigger }`，trigger = 任务存储的
 *   trigger_type wire 值）通知 Sidecar；
 * - createManual 落库后发布 BridgeSyncTaskCreatedEvent（同步上下文激活时延后到
 *   afterCommit 才发布），wake-up 收到事件且源在线 → 立即通知；源离线 → 不通知
 *   （任务保持 pending，等隧道上线的事件补发）。
 *
 * @author UIAM Team
 */
class BridgeTunnelWakeUpTest {

    private val identitySourceRepository = mock(IdentitySourceRepository::class.java)
    private val syncTaskRepository = mock(IdentitySourceSyncTaskRepository::class.java)
    private val membershipRepository = mock(MembershipRepository::class.java)
    private val syncTaskService = mock(IBridgeSyncTaskService::class.java)
    private val rpc = mock(BridgeTunnelRpc::class.java)
    private val eventPublisher = mock(ApplicationEventPublisher::class.java)

    /** 真实服务（mock 仓储），验证 createManual → 事件发布 → wake-up 通知的全链路 */
    private val taskService = BridgeSyncTaskService(
        identitySourceRepository,
        syncTaskRepository,
        membershipRepository,
        eventPublisher,
    )

    private val wakeUp = BridgeTunnelWakeUp(identitySourceRepository, syncTaskRepository, syncTaskService, rpc)

    private val sourceUuid = "01980000-0000-7000-8000-00000000aa01"

    init {
        RequestContext.clear()
    }

    @AfterTest
    fun cleanup() {
        RequestContext.clear()
        if (TransactionSynchronizationManager.isSynchronizationActive()) {
            TransactionSynchronizationManager.clearSynchronization()
        }
    }

    private fun source(id: Long = 1L) = IdentitySourceEntity(
        id = id,
        uuid = sourceUuid,
        tenantId = 1L,
        name = "老 ERP",
        code = "legacy-erp",
        type = IdentitySourceRepository.SOURCE_TYPE_SIDECAR,
        status = 1,
        sidecarApplicationId = 77L,
    )

    private fun task(uuid: String, trigger: String) = IdentitySourceSyncTaskEntity(
        id = uuid.hashCode().toLong(),
        uuid = uuid,
        tenantId = 1L,
        sourceId = 1L,
        triggerType = trigger,
        status = "pending",
    )

    @Test
    fun `tunnel online flushes pending sync tasks as sync trigger_pull`() {
        `when`(identitySourceRepository.findByUuid(sourceUuid)).thenReturn(source())
        `when`(syncTaskRepository.findPending(eq(1L), any())).thenReturn(
            listOf(task("task-uuid-1", "manual"), task("task-uuid-2", "scheduled")),
        )

        wakeUp.onTunnelOnline(BridgeTunnelOnlineEvent(sourceUuid))

        // 先收割超时 pending，再读存活 pending（inOrder）
        val order = inOrder(syncTaskService, syncTaskRepository, rpc)
        order.verify(syncTaskService).expireStale(1L)
        order.verify(syncTaskRepository).findPending(eq(1L), any())
        order.verify(rpc).notify(
            eq(sourceUuid),
            eq(SYNC_TRIGGER_PULL),
            argThat { this["sync_task_uuid"] == "task-uuid-1" && this["trigger"] == "manual" },
        )
        order.verify(rpc).notify(
            eq(sourceUuid),
            eq(SYNC_TRIGGER_PULL),
            argThat { this["sync_task_uuid"] == "task-uuid-2" && this["trigger"] == "scheduled" },
        )
    }

    @Test
    fun `manual task on an online source is sent immediately`() {
        `when`(identitySourceRepository.findByUuid(sourceUuid)).thenReturn(source())
        `when`(rpc.isOnline(sourceUuid)).thenReturn(true)
        // insert 时补 uuid（真实仓储 prepareForInsert 的行为，mock 仓储需手动模拟）
        `when`(syncTaskRepository.insert(anyOrNull())).thenAnswer { invocation ->
            val entity = invocation.getArgument<IdentitySourceSyncTaskEntity>(0)
            entity.uuid = "task-uuid-1"
            1
        }

        // 无激活事务同步 → createManual 直接发布事件（生产路径为 afterCommit）
        taskService.createManual(sourceUuid)
        val events = argumentCaptor<BridgeSyncTaskCreatedEvent> {
            verify(eventPublisher).publishEvent(capture())
        }
        assertEquals("task-uuid-1", events.firstValue.taskUuid)
        assertEquals(BridgeSyncTriggerType.MANUAL.wireValue(), events.firstValue.trigger)

        wakeUp.onSyncTaskCreated(events.firstValue)

        verify(rpc).notify(
            eq(sourceUuid),
            eq(SYNC_TRIGGER_PULL),
            argThat { this["sync_task_uuid"] == "task-uuid-1" && this["trigger"] == "manual" },
        )
    }

    @Test
    fun `manual task on an offline source stays pending`() {
        `when`(rpc.isOnline(sourceUuid)).thenReturn(false)

        wakeUp.onSyncTaskCreated(BridgeSyncTaskCreatedEvent(sourceUuid, "task-uuid-1", "manual"))

        verify(rpc, never()).notify(any(), any(), any())
    }

    @Test
    fun `createManual defers the wake-up event until after commit`() {
        `when`(identitySourceRepository.findByUuid(sourceUuid)).thenReturn(source())
        `when`(syncTaskRepository.insert(anyOrNull())).thenAnswer { invocation ->
            val entity = invocation.getArgument<IdentitySourceSyncTaskEntity>(0)
            entity.uuid = "task-uuid-1"
            1
        }

        TransactionSynchronizationManager.initSynchronization()
        try {
            taskService.createManual(sourceUuid)
            // 事务未提交：事件不得发布（Sidecar 不得收到未提交的 sync_task_uuid）
            verify(eventPublisher, never()).publishEvent(anyOrNull<BridgeSyncTaskCreatedEvent>())

            TransactionSynchronizationManager.getSynchronizations().forEach { it.afterCommit() }
            val events = argumentCaptor<BridgeSyncTaskCreatedEvent> {
                verify(eventPublisher).publishEvent(capture())
            }
            assertEquals("task-uuid-1", events.firstValue.taskUuid)
            assertTrue(TransactionSynchronizationManager.isSynchronizationActive())
        } finally {
            TransactionSynchronizationManager.clearSynchronization()
        }
    }

    @Test
    fun `wake-up failure on tunnel online does not propagate to the hub`() {
        `when`(identitySourceRepository.findByUuid(sourceUuid)).thenReturn(source())
        whenever(syncTaskService.expireStale(eq(1L), any())).thenThrow(IllegalStateException("db down"))

        // 不抛：收割失败只记日志，隧道会话不受影响
        wakeUp.onTunnelOnline(BridgeTunnelOnlineEvent(sourceUuid))
    }

    @Test
    fun `a notify failure after commit does not propagate to the admin request thread`() {
        whenever(rpc.isOnline(sourceUuid)).thenReturn(true)
        whenever(rpc.notify(eq(sourceUuid), any(), any())).thenThrow(IllegalStateException("redis down"))

        // 不抛：已提交的手动任务不能因通知失败变 500
        wakeUp.onSyncTaskCreated(BridgeSyncTaskCreatedEvent(sourceUuid, "task-uuid-1", "manual"))
    }
}
