package net.uiam.bridge.tunnel

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.mockito.ArgumentMatchers.anyString
import org.mockito.ArgumentMatchers.isNull
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.mockito.kotlin.any
import org.mockito.kotlin.argumentCaptor
import org.mockito.kotlin.eq
import org.mockito.kotlin.mock
import org.mockito.kotlin.whenever
import org.redisson.api.RBucket
import org.redisson.api.RedissonClient
import org.redisson.api.RTopic
import org.redisson.api.listener.MessageListener
import tools.jackson.databind.json.JsonMapper

/**
 * RedissonBridgeTunnelRouter 单测（Mockito 模拟 RedissonClient / RTopic / RBucket，
 * 不需要真实 Redis）：
 *
 * - routeToSource → 发布到源 topic `uiam:bridge:tunnel:{sourceUuid}`（信封 JSON）；
 * - routeToNode → 发布到节点收件箱 `uiam:bridge:tunnel:node:{nodeId}`；
 * - 会话 open：presence key 写本节点 id（75 秒 TTL）+ 订阅源 topic；close：退订 +
 *   仅当 presence 仍指向本节点时删除（绝不删他节点的呈现）；
 * - 跨节点顶替：open 时 presence 已被其它节点持有 → 向旧持有者的节点 topic
 *   发布 close 控制帧信封（旧会话必须被关闭）；
 * - 本节点收件箱信封（跨节点应答回程）解码后进入 sink。
 *
 * @author UIAM Team
 */
class RedissonBridgeTunnelRouterTest {

    private val redisson = mock(RedissonClient::class.java)
    private val sourceTopic = mock(RTopic::class.java)
    private val nodeTopic = mock(RTopic::class.java)
    private val bucket = mock<RBucket<String>>()
    private val delivered = mutableListOf<BridgeTunnelEnvelope>()
    private val mapper: JsonMapper = JsonMapper.builder().findAndAddModules().build()

    private val sourceTopicName = "uiam:bridge:tunnel:src-uuid-1"
    private val nodeTopicName = "uiam:bridge:tunnel:node:node-1"

    // 惰性构造：init 块的 topic stub 必须先于路由器构造（其构造器订阅节点收件箱）
    private val router: RedissonBridgeTunnelRouter by lazy {
        RedissonBridgeTunnelRouter(redisson, "node-1", { delivered += it }, mapper)
    }

    init {
        // 通配 stub 在前，具体 topic 的 stub 在后（后声明优先匹配）
        whenever(redisson.getTopic(anyString(), any())).thenReturn(mock(RTopic::class.java))
        whenever(redisson.getTopic(eq(sourceTopicName), any())).thenReturn(sourceTopic)
        whenever(redisson.getTopic(eq(nodeTopicName), any())).thenReturn(nodeTopic)
        whenever(redisson.getBucket<String>(anyString(), any())).thenReturn(bucket)
    }

    private fun envelope(frame: BridgeTunnelFrame) = BridgeTunnelEnvelope("src-uuid-1", "node-1", frame)

    private fun publishedEnvelope(topic: RTopic): BridgeTunnelEnvelope {
        val published = argumentCaptor<String> { verify(topic).publish(capture()) }
        return mapper.readValue(published.firstValue, BridgeTunnelEnvelope::class.java)
    }

    @Test
    fun `routeToSource publishes to the source topic`() {
        router.routeToSource("src-uuid-1", envelope(BridgeTunnelFrame.request("f-1", BridgeTunnelMethods.AUTH_VERIFY_PASSWORD, mapOf("username" to "alice"))))

        val decoded = publishedEnvelope(sourceTopic)
        assertEquals("src-uuid-1", decoded.sourceUuid)
        assertEquals("node-1", decoded.replyToNode)
        assertEquals("rpc_request", decoded.frame.type)
    }

    @Test
    fun `routeToNode publishes to the node inbox topic`() {
        router.routeToNode("node-1", envelope(BridgeTunnelFrame.request("f-2", BridgeTunnelMethods.SYNC_WRITEBACK, emptyMap())))

        assertEquals("sync.writeback", publishedEnvelope(nodeTopic).frame.method)
    }

    @Test
    fun `session open subscribes and session close unsubscribes`() {
        whenever(bucket.get()).thenReturn("node-1")
        whenever(sourceTopic.addListener(eq(String::class.java), any())).thenReturn(7)

        router.onSessionOpened("src-uuid-1")

        // presence 写本节点 + 75 秒 TTL；同节点重复 open 不发顶替控制帧
        verify(bucket).set("node-1", BridgeTunnelRouter.PRESENCE_TTL)
        verify(sourceTopic).addListener(eq(String::class.java), any())
        verify(nodeTopic, never()).publish(any())

        router.onSessionClosed("src-uuid-1")

        verify(sourceTopic).removeListener(7)
        // presence 仍指向本节点 → 删除（compareAndSet 保证不误删并发接管后的新呈现）
        verify(bucket).compareAndSet(eq("node-1"), isNull())
    }

    @Test
    fun `a close control frame is routed to the previous owner when another node takes over`() {
        whenever(bucket.get()).thenReturn("other-node")
        // close 控制帧发往旧持有者（other-node）的收件箱 topic
        whenever(redisson.getTopic(eq("uiam:bridge:tunnel:node:other-node"), any())).thenReturn(nodeTopic)

        router.onSessionOpened("src-uuid-1")

        // presence 覆写为本节点，并给旧持有者的节点收件箱发 close 控制帧
        verify(bucket).set("node-1", BridgeTunnelRouter.PRESENCE_TTL)
        val decoded = publishedEnvelope(nodeTopic)
        assertEquals("src-uuid-1", decoded.sourceUuid)
        assertEquals(BridgeTunnelFrame.TYPE_CLOSE, decoded.frame.type)
    }

    @Test
    fun `presence of another node is never deleted on close`() {
        whenever(bucket.get()).thenReturn("other-node")

        router.onSessionClosed("src-uuid-1")

        verify(bucket, never()).compareAndSet(eq("node-1"), isNull())
    }

    @Test
    fun `inbound node inbox message is decoded into the sink`() {
        // 访问 router 触发惰性构造（构造器订阅节点收件箱），再捕获监听器
        assertEquals("node-1", router.nodeId)
        val listener = argumentCaptor<MessageListener<String>> {
            verify(nodeTopic).addListener(eq(String::class.java), capture())
        }
        val json = mapper.writeValueAsString(envelope(BridgeTunnelFrame.request("f-3", BridgeTunnelMethods.AUTH_VERIFY_PASSWORD, emptyMap())))

        listener.firstValue.onMessage(nodeTopicName, json)

        assertEquals(1, delivered.size)
        assertEquals("f-3", delivered.single().frame.frameId)
    }
}
