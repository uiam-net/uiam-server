package net.uiam.bridge.tunnel

import java.time.Clock
import java.time.Duration
import java.util.concurrent.ConcurrentHashMap

/**
 * 进程内 [BridgeTunnelRouter]（legacy ERP sidecar bridge）。
 *
 * 无 `RedissonClient` bean（单实例部署 / 单元测试）时的路由实现：
 * 会话呈现 = 进程内 map（[PRESENCE_TTL] idle 过期，`isPresent` 时惰性清理），
 * `routeToNode` 只投递本节点收件箱（进程内没有其它节点）。
 * 单元测试在 hub 构造后以 [bindSink] 回填本地投递出口。
 *
 * @author UIAM Team
 */
open class LocalBridgeTunnelRouter(
    override val nodeId: String,
    initialSink: BridgeTunnelEnvelopeSink? = null,
    private val clock: Clock = Clock.systemUTC(),
) : BridgeTunnelRouter {

    /** sourceUuid → 最近呈现（入站帧/打开会话）时刻 */
    private val sessions = ConcurrentHashMap<String, java.time.Instant>()

    @Volatile
    private var sink: BridgeTunnelEnvelopeSink? = initialSink

    /** 绑定本地投递出口（生产装配于构造参数；单测在 hub 构造后回填） */
    fun bindSink(sink: BridgeTunnelEnvelopeSink) {
        this.sink = sink
    }

    override fun onSessionOpened(sourceUuid: String) {
        sessions[sourceUuid] = clock.instant()
    }

    override fun onSessionClosed(sourceUuid: String) {
        sessions.remove(sourceUuid)
    }

    override fun routeToSource(sourceUuid: String, envelope: BridgeTunnelEnvelope) {
        if (isPresent(sourceUuid)) sink?.accept(envelope)
    }

    override fun routeToNode(nodeId: String, envelope: BridgeTunnelEnvelope) {
        // 进程内单节点：仅本节点收件箱可达，其余节点不存在，投递即丢弃
        if (nodeId == this.nodeId) sink?.accept(envelope)
    }

    override fun touch(sourceUuid: String) {
        sessions[sourceUuid]?.let { sessions[sourceUuid] = clock.instant() }
    }

    override fun isPresent(sourceUuid: String): Boolean {
        val touchedAt = sessions[sourceUuid] ?: return false
        if (Duration.between(touchedAt, clock.instant()) >= BridgeTunnelRouter.PRESENCE_TTL) {
            sessions.remove(sourceUuid, touchedAt)
            return false
        }
        return true
    }
}
