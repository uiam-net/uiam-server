package net.uiam.bridge.tunnel

import org.redisson.api.RedissonClient
import org.redisson.client.codec.StringCodec
import org.slf4j.LoggerFactory
import tools.jackson.databind.json.JsonMapper
import java.util.concurrent.ConcurrentHashMap

/**
 * Redisson 版 [BridgeTunnelRouter]（legacy ERP sidecar bridge，多节点部署）。
 *
 * - 源 topic：`uiam:bridge:tunnel:{sourceUuid}` — 会话持有节点在 [onSessionOpened]
 *   时订阅、[onSessionClosed] 时退订；投递 rpc_request 到会话所在节点；
 * - 节点收件箱：`uiam:bridge:tunnel:node:{nodeId}` — 构造时常驻订阅，接收跨节点
 *   rpc_response 回程与本节点被接管时的 close 控制帧；
 * - presence：`uiam:bridge:tunnel:presence:{sourceUuid}`，值 = 呈现节点 id，
 *   TTL [PRESENCE_TTL]（[touch] 每入站帧刷新）；close 时仅当仍指向本节点才删除
 *   （compareAndSet 保证绝不误删并发接管后新节点的呈现）；open 时若已被其它节点
 *   持有，向旧持有者收件箱投 close 控制帧（跨节点顶替）。
 *
 * 消息在 RTopic 上以 StringCodec JSON 信封（[BridgeTunnelEnvelope]）流转，坏消息
 * 静默丢弃（不破坏订阅线程）。
 *
 * @author UIAM Team
 */
open class RedissonBridgeTunnelRouter(
    private val redisson: RedissonClient,
    override val nodeId: String,
    private val sink: BridgeTunnelEnvelopeSink,
    private val mapper: JsonMapper = DEFAULT_MAPPER,
) : BridgeTunnelRouter {

    /** sourceUuid → 源 topic 订阅 listener id */
    private val listenerIds = ConcurrentHashMap<String, Int>()

    init {
        // 常驻节点收件箱：跨节点应答回程 / 接管 close 控制帧都投到 uiam:bridge:tunnel:node:{nodeId}
        nodeTopic(nodeId).addListener(String::class.java) { _, message -> decode(message)?.let(sink::accept) }
    }

    override fun onSessionOpened(sourceUuid: String) {
        val presence = presenceBucket(sourceUuid)
        val previousOwner = presence.get()
        presence.set(nodeId, BridgeTunnelRouter.PRESENCE_TTL)
        if (previousOwner != null && previousOwner != nodeId) {
            routeToNode(previousOwner, BridgeTunnelEnvelope(sourceUuid, nodeId, BridgeTunnelFrame.supersede()))
            logger.info("bridge tunnel takeover: source={} previousOwner={} node={}", sourceUuid, previousOwner, nodeId)
        }
        val topic = sourceTopic(sourceUuid)
        listenerIds.remove(sourceUuid)?.let { topic.removeListener(it) }
        val listenerId = topic.addListener(String::class.java) { _, message -> decode(message)?.let(sink::accept) }
        listenerIds[sourceUuid] = listenerId
    }

    override fun onSessionClosed(sourceUuid: String) {
        listenerIds.remove(sourceUuid)?.let { sourceTopic(sourceUuid).removeListener(it) }
        val presence = presenceBucket(sourceUuid)
        // 仅当 presence 仍指向本节点时删除（compareAndSet 失败 = 已被其它节点接管，保持其呈现）
        if (presence.get() == nodeId) presence.compareAndSet(nodeId, null)
    }

    override fun routeToSource(sourceUuid: String, envelope: BridgeTunnelEnvelope) {
        sourceTopic(sourceUuid).publish(mapper.writeValueAsString(envelope))
    }

    override fun routeToNode(nodeId: String, envelope: BridgeTunnelEnvelope) {
        nodeTopic(nodeId).publish(mapper.writeValueAsString(envelope))
    }

    override fun touch(sourceUuid: String) {
        // 只有仍呈现该源时才刷新（迟到入站帧不得重建已关闭会话的 presence）
        if (listenerIds.containsKey(sourceUuid)) presenceBucket(sourceUuid).set(nodeId, BridgeTunnelRouter.PRESENCE_TTL)
    }

    override fun isPresent(sourceUuid: String): Boolean = presenceBucket(sourceUuid).isExists

    // ================================ private ================================

    private fun sourceTopic(sourceUuid: String) = redisson.getTopic(SOURCE_TOPIC_PREFIX + sourceUuid, StringCodec.INSTANCE)

    private fun nodeTopic(nodeId: String) = redisson.getTopic(NODE_TOPIC_PREFIX + nodeId, StringCodec.INSTANCE)

    private fun presenceBucket(sourceUuid: String) =
        redisson.getBucket<String>(PRESENCE_KEY_PREFIX + sourceUuid, StringCodec.INSTANCE)

    private fun decode(message: String): BridgeTunnelEnvelope? = runCatching {
        mapper.readValue(message, BridgeTunnelEnvelope::class.java)
    }.getOrNull()

    companion object {
        private val logger = LoggerFactory.getLogger(RedissonBridgeTunnelRouter::class.java)

        private val DEFAULT_MAPPER: JsonMapper = JsonMapper.builder().findAndAddModules().build()

        const val SOURCE_TOPIC_PREFIX = "uiam:bridge:tunnel:"
        const val NODE_TOPIC_PREFIX = "uiam:bridge:tunnel:node:"
        const val PRESENCE_KEY_PREFIX = "uiam:bridge:tunnel:presence:"
    }
}
