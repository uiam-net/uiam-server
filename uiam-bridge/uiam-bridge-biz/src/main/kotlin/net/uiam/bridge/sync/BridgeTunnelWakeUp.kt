package net.uiam.bridge.sync

import org.slf4j.LoggerFactory
import org.springframework.context.event.EventListener
import org.springframework.stereotype.Component
import net.uiam.bridge.domain.enums.BridgeSyncTriggerType
import net.uiam.bridge.service.IBridgeSyncTaskService
import net.uiam.bridge.tunnel.BridgeTunnelMethods
import net.uiam.bridge.tunnel.BridgeTunnelOnlineEvent
import net.uiam.bridge.tunnel.BridgeTunnelRpc
import net.uiam.core.domain.entity.IdentitySourceSyncTaskEntity
import net.uiam.core.repository.IdentitySourceRepository
import net.uiam.core.repository.IdentitySourceSyncTaskRepository
import java.time.OffsetDateTime

/**
 * 手动触发同步任务的事件（[BridgeSyncTaskService.createManual] 落库后发布）。
 *
 * 事务同步激活时延迟到 afterCommit 才发布——Sidecar 永远收不到未提交的
 * sync_task_uuid（同一事务内先落库、提交后唤醒，规避构造环：
 * 服务发布事件而非直接引用 wake-up）。
 *
 * @author UIAM Team
 */
data class BridgeSyncTaskCreatedEvent(
    val sourceUuid: String,
    val taskUuid: String,
    /** 任务的 trigger_type wire 值（manual/scheduled/startup） */
    val trigger: String,
)

/**
 * 隧道唤醒（legacy ERP sidecar bridge）：把待拉取的同步任务通过反向隧道推给 Sidecar。
 *
 * 两个入口：
 * - [onTunnelOnline]（[BridgeTunnelOnlineEvent]）：先 [IBridgeSyncTaskService.expireStale]
 *   收割超时 pending，再把存活 pending 逐个 `sync.trigger_pull` 通知（Sidecar 启动/
 *   重连即获知全部待办任务）；
 * - [onSyncTaskCreated]（[BridgeSyncTaskCreatedEvent]，createManual 提交后发布）：
 *   源在线则立即通知；离线静默跳过——任务保持 pending，隧道上线事件按存活 pending 补发。
 *
 * 依赖 [IBridgeSyncTaskService]（而非服务反向依赖本类），无构造环。
 *
 * @author UIAM Team
 */
@Component
open class BridgeTunnelWakeUp(
    private val identitySourceRepository: IdentitySourceRepository,
    private val syncTaskRepository: IdentitySourceSyncTaskRepository,
    private val syncTaskService: IBridgeSyncTaskService,
    private val rpc: BridgeTunnelRpc,
) {

    private val logger = LoggerFactory.getLogger(BridgeTunnelWakeUp::class.java)

    /** 隧道上线：收割超时 pending 后，逐个通知存活 pending 任务（失败只记日志，不外抛） */
    @EventListener
    open fun onTunnelOnline(event: BridgeTunnelOnlineEvent) {
        try {
            val sourceUuid = event.sourceUuid
            val sourceId = identitySourceRepository.findByUuid(sourceUuid)?.id ?: return
            syncTaskService.expireStale(sourceId)
            val pending = syncTaskRepository.findPending(sourceId, OffsetDateTime.now())
            pending.forEach { task -> notifyPull(sourceUuid, task) }
            logger.info("bridge tunnel wake up flushed pending sync tasks: source={} count={}", sourceUuid, pending.size)
        } catch (ex: Exception) {
            // 唤醒失败绝不外抛：监听在 WebSocket 处理线程内联执行，异常会撕掉刚建立的会话
            logger.warn("bridge tunnel wake up failed: source={} reason={}", event.sourceUuid, ex.javaClass.simpleName)
        }
    }

    /** 手动任务落库并提交：源在线立即通知，离线保持 pending（上线事件补发）；失败只记日志，不外抛 */
    @EventListener
    open fun onSyncTaskCreated(event: BridgeSyncTaskCreatedEvent) {
        try {
            if (!rpc.isOnline(event.sourceUuid)) {
                logger.info("bridge tunnel wake up skipped offline source: source={} task={}", event.sourceUuid, event.taskUuid)
                return
            }
            rpc.notify(
                event.sourceUuid,
                BridgeTunnelMethods.SYNC_TRIGGER_PULL,
                triggerPullPayload(event.taskUuid, event.trigger),
            )
        } catch (ex: Exception) {
            // 已提交的手动任务不能因通知失败把管理端请求变 500（任务保持 pending，上线事件补发）
            logger.warn(
                "bridge tunnel wake up notify failed: source={} task={} reason={}",
                event.sourceUuid, event.taskUuid, ex.javaClass.simpleName,
            )
        }
    }

    // ================================ private ================================

    /** sync.trigger_pull 载荷：`{ sync_task_uuid, trigger }`（trigger = 存储 wire 值） */
    private fun triggerPullPayload(taskUuid: String, trigger: String): Map<String, Any?> =
        mapOf("sync_task_uuid" to taskUuid, "trigger" to trigger)

    private fun notifyPull(sourceUuid: String, task: IdentitySourceSyncTaskEntity) {
        val taskUuid = task.uuid ?: return
        val trigger = task.triggerType ?: BridgeSyncTriggerType.MANUAL.code
        rpc.notify(sourceUuid, BridgeTunnelMethods.SYNC_TRIGGER_PULL, triggerPullPayload(taskUuid, trigger))
    }
}
