package net.uiam.bridge.tunnel

import org.slf4j.LoggerFactory
import org.springframework.scheduling.annotation.Scheduled
import org.springframework.stereotype.Component
import net.uiam.core.domain.enums.bridge.BridgeTunnelStatus
import net.uiam.core.repository.IdentitySourceRepository
import java.time.OffsetDateTime

/**
 * 隧道心跳与状态对账（legacy ERP sidecar bridge）。
 *
 * 两个 `@Scheduled` 作业（`@EnableScheduling` 已在 Boot 应用上开启；单测直调方法，
 * 不依赖调度器）：
 * - ping 循环（`uiam.bridge.tunnel.ping-interval-ms`，默认 [BridgeTunnelHub.PING_INTERVAL]）：
 *   探测、关闭 idle 超 [BridgeTunnelHub.IDLE_TIMEOUT] 的会话、按 15 秒节流持久化心跳；
 * - 状态对账（`uiam.bridge.tunnel.reconcile-interval-ms`，默认 15000）：
 *   `listOnlineSidecarSources()` 中已无任何节点呈现的源回写 offline
 *   （last_heartbeat_at 沿用该源既有值，保证列语义 = 最后一次被听到）；仍被呈现的
 *   源不动——绝不翻转其它节点正在呈现的源。
 *
 * @author UIAM Team
 */
@Component
open class BridgeTunnelHeartbeat(
    private val hub: BridgeTunnelHub,
    private val router: BridgeTunnelRouter,
    private val identitySourceRepository: IdentitySourceRepository,
) {

    private val logger = LoggerFactory.getLogger(BridgeTunnelHeartbeat::class.java)

    /** ping 循环：探测帧 + idle 超时关闭 + 节流心跳落库（逻辑在 Hub，本类只负责调度与兜底） */
    @Scheduled(
        fixedDelayString = "\${uiam.bridge.tunnel.ping-interval-ms:25000}",
        initialDelay = 25000,
    )
    open fun pingCycle() {
        runCatching { hub.pingCycle() }
            .onFailure { logger.warn("bridge tunnel ping cycle failed: {}", it.message) }
    }

    /** 状态对账：库上 online 但无任何节点呈现的源 → offline（永不翻转他节点呈现的源）；顺带清扫过期回程记录 */
    @Scheduled(
        fixedDelayString = "\${uiam.bridge.tunnel.reconcile-interval-ms:15000}",
        initialDelay = 15000,
    )
    open fun reconcileTunnelStatus() {
        runCatching {
            hub.sweepExpiredForwardedReplies()
            val now = OffsetDateTime.now()
            identitySourceRepository.listOnlineSidecarSources().forEach { source ->
                val sourceId = source.id ?: return@forEach
                val sourceUuid = source.uuid ?: return@forEach
                if (router.isPresent(sourceUuid)) return@forEach
                identitySourceRepository.updateTunnelStatus(sourceId, BridgeTunnelStatus.OFFLINE, source.lastHeartbeatAt ?: now)
                logger.info("bridge tunnel reconciled offline: source={}", sourceUuid)
            }
        }.onFailure { logger.warn("bridge tunnel reconcile failed: {}", it.message) }
    }
}
