package net.uiam.bridge.tunnel

import ch.qos.logback.classic.Logger
import ch.qos.logback.classic.spi.ILoggingEvent
import ch.qos.logback.core.read.ListAppender
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.Mockito.mock
import org.mockito.Mockito.verify
import org.mockito.kotlin.any
import org.mockito.kotlin.argThat
import org.mockito.kotlin.eq
import org.mockito.kotlin.never
import org.mockito.kotlin.times
import org.mockito.kotlin.whenever
import org.springframework.context.ApplicationEventPublisher
import org.springframework.web.socket.CloseStatus
import net.uiam.bridge.tunnel.BridgeTunnelFrame.Companion.responseOk
import net.uiam.bridge.tunnel.BridgeTunnelMethods.AUTH_VERIFY_PASSWORD
import net.uiam.bridge.tunnel.BridgeTunnelMethods.ERP_PROXY_INVOKE
import net.uiam.bridge.tunnel.BridgeTunnelMethods.SYNC_TRIGGER_PULL
import net.uiam.core.domain.enums.ErrorCodeEnum.IDENTITY_SOURCE_UNREACHABLE
import net.uiam.core.domain.enums.bridge.BridgeTunnelStatus.OFFLINE
import net.uiam.core.domain.enums.bridge.BridgeTunnelStatus.ONLINE
import net.uiam.core.repository.IdentitySourceRepository
import tech.zhenbei.unilibs.rest.problem.ProblemException
import tools.jackson.databind.json.JsonMapper
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.OffsetDateTime
import java.time.ZoneId
import java.time.ZoneOffset
import java.util.concurrent.CompletionException

/**
 * BridgeTunnelHub 单测（fake 连接 + LocalBridgeTunnelRouter，无 WS 容器/无 Redis）：
 *
 * - rpc request 经本地连接送达，匹配 frame_id 的 rpc_response 完成 future；
 * - 未知 frame_id 的应答被忽略；离线与超时一律 `identity_source_unreachable`
 *   （join() 解包 CompletionException，cause 为 ProblemException）；
 * - 入站 ping 回 pong；open/close 驱动 tunnel_status online/offline 落库；
 * - notify 无挂起 future（离线静默丢弃）；auth.verify_password 载荷永不入日志；
 * - wire 帧严格携带 spec key；同源新会话顶替旧会话（旧 close 不回写 offline）；
 * - 跨节点：request 经源 topic 出站并带 replyTo，response 经节点收件箱回程完成 future；
 *   接管方 close 控制帧关闭本地旧会话且不把已被新节点呈现的源翻成 offline。
 *
 * @author UIAM Team
 */
class BridgeTunnelHubTest {

    private class MutableClock(var instant: Instant = Instant.parse("2026-12-06T00:00:00Z")) : Clock() {
        override fun getZone(): ZoneId = ZoneOffset.UTC
        override fun withZone(zone: ZoneId?): Clock = this
        override fun instant(): Instant = instant
        fun advanceBy(duration: Duration) {
            instant = instant.plus(duration)
        }
    }

    /** 记录帧的 fake 连接（每会话一实例，Hub 的连接同一性判别依赖此约定） */
    private class FakeConnection : BridgeTunnelConnection {
        val sent = mutableListOf<String>()
        val closed = mutableListOf<CloseStatus>()
        override fun sendText(text: String) {
            sent += text
        }
        override fun close(status: CloseStatus) {
            closed += status
        }
    }

    /** sendText 抛错的故障连接（ping 周期隔离用） */
    private class ThrowingConnection : BridgeTunnelConnection {
        override fun sendText(text: String) {
            throw IllegalStateException("socket stuck")
        }
        override fun close(status: CloseStatus) { /* no-op */ }
    }

    /** 跨节点行为用的记录路由器：presence 由测试手工给定，可注入故障，出站信封可断言，sink 可注入回程信封 */
    private class RecordingRouter(
        override val nodeId: String,
        @Volatile var present: Boolean = false,
        @Volatile var failRouting: Boolean = false,
        @Volatile var failPresence: Boolean = false,
        @Volatile var failTouch: Boolean = false,
    ) : BridgeTunnelRouter {
        val routedToSource = mutableListOf<Pair<String, BridgeTunnelEnvelope>>()
        val routedToNode = mutableListOf<Pair<String, BridgeTunnelEnvelope>>()
        val opened = mutableListOf<String>()
        val closed = mutableListOf<String>()
        var sink: BridgeTunnelEnvelopeSink? = null
        override fun onSessionOpened(sourceUuid: String) {
            opened += sourceUuid
        }
        override fun onSessionClosed(sourceUuid: String) {
            closed += sourceUuid
        }
        override fun routeToSource(sourceUuid: String, envelope: BridgeTunnelEnvelope) {
            if (failRouting) throw IllegalStateException("redis down")
            routedToSource += sourceUuid to envelope
        }
        override fun routeToNode(nodeId: String, envelope: BridgeTunnelEnvelope) {
            if (failRouting) throw IllegalStateException("redis down")
            routedToNode += nodeId to envelope
        }
        override fun touch(sourceUuid: String) {
            if (failTouch) throw IllegalStateException("redis down")
        }
        override fun isPresent(sourceUuid: String): Boolean {
            if (failPresence) throw IllegalStateException("redis down")
            return present
        }
    }

    private val identitySourceRepository = mock(IdentitySourceRepository::class.java)
    private val clock = MutableClock()

    private val sourceUuid = "01980000-0000-7000-8000-00000000aa01"
    private val sourceId = 1L

    private val router = LocalBridgeTunnelRouter("node-1")
    private val hub = BridgeTunnelHub(
        router = router,
        identitySourceRepository = identitySourceRepository,
        eventPublisher = { },
        clock = clock,
    )
    private val mapper: JsonMapper = JsonMapper.builder().findAndAddModules().build()

    init {
        router.bindSink(hub)
    }

    /** 打开会话并清掉 open 阶段产生的帧，返回连接供断言 */
    private fun openSession(hub: BridgeTunnelHub = this.hub): FakeConnection {
        val connection = FakeConnection()
        hub.onOpen(sourceUuid, sourceId, connection)
        connection.sent.clear()
        return connection
    }

    private fun parse(text: String): Map<*, *> = mapper.readValue(text, Map::class.java)

    private fun okResponse(frameId: String, payload: Map<String, Any?>): String =
        mapper.writeValueAsString(responseOk(frameId, payload))

    private fun errResponse(frameId: String, code: String, message: String): String =
        mapper.writeValueAsString(BridgeTunnelFrame.responseError(frameId, code, message))

    // ================================ rpc request/response ================================

    @Test
    fun `rpc request reaches the local connection and completes on the matching rpc_response`() {
        val connection = openSession()
        val future = hub.request(sourceUuid, AUTH_VERIFY_PASSWORD, mapOf("username" to "alice", "password" to "pw"), Duration.ofSeconds(5))
        assertFalse(future.isDone)
        val requestFrame = parse(connection.sent.single())
        assertEquals(BridgeTunnelFrame.TYPE_RPC_REQUEST, requestFrame["type"])
        assertEquals(AUTH_VERIFY_PASSWORD, requestFrame["method"])
        val frameId = requestFrame["frame_id"] as String

        hub.onText(sourceUuid, okResponse(frameId, mapOf("verified" to true)))

        assertTrue(future.isDone)
        assertEquals(mapOf("verified" to true), future.getNow(null))
    }

    @Test
    fun `rpc response with an unknown frame_id is ignored`() {
        val connection = openSession()
        hub.onText(sourceUuid, okResponse("unknown-frame-id", mapOf("verified" to true)))
        assertTrue(connection.sent.isEmpty())
    }

    @Test
    fun `rpc on an offline source fails with identity_source_unreachable`() {
        val exception = assertThrows<CompletionException> {
            hub.request(sourceUuid, AUTH_VERIFY_PASSWORD, mapOf("username" to "alice"), Duration.ofSeconds(5)).join()
        }
        val cause = exception.cause
        assertTrue(cause is ProblemException, "cause 应为 ProblemException，实际 $cause")
        assertEquals(IDENTITY_SOURCE_UNREACHABLE.problemCode, (cause as ProblemException).code)
    }

    @Test
    fun `rpc timeout fails with identity_source_unreachable`() {
        openSession()
        val exception = assertThrows<CompletionException> {
            hub.request(sourceUuid, AUTH_VERIFY_PASSWORD, mapOf("username" to "alice"), Duration.ofMillis(50)).join()
        }
        val cause = exception.cause
        assertTrue(cause is ProblemException, "cause 应为 ProblemException，实际 $cause")
        assertEquals(IDENTITY_SOURCE_UNREACHABLE.problemCode, (cause as ProblemException).code)
    }

    // ================================ ping / heartbeat ================================

    @Test
    fun `inbound ping replies pong and refreshes heartbeat`() {
        val connection = openSession()
        clock.advanceBy(Duration.ofSeconds(5))
        hub.onText(sourceUuid, mapper.writeValueAsString(BridgeTunnelFrame.ping()))
        assertEquals(BridgeTunnelFrame.TYPE_PONG, parse(connection.sent.single())["type"])
        // 心跳刷新可见：距 open 持久化已 16 秒（越过 15 秒节流）→ ping 周期把 last_inbound 落库
        clock.advanceBy(Duration.ofSeconds(11))
        hub.pingCycle()
        verify(identitySourceRepository, times(2)).updateTunnelStatus(eq(sourceId), eq(ONLINE), argThat { heartbeatAt: OffsetDateTime? -> heartbeatAt != null })
    }

    // ================================ open / close ================================

    @Test
    fun `open marks the source online and close marks it offline`() {
        val connection = openSession()
        verify(identitySourceRepository).updateTunnelStatus(eq(sourceId), eq(ONLINE), argThat { heartbeatAt: OffsetDateTime? -> heartbeatAt != null })
        clock.advanceBy(Duration.ofSeconds(5))
        hub.onClose(sourceUuid, connection)
        verify(identitySourceRepository).updateTunnelStatus(eq(sourceId), eq(OFFLINE), argThat { heartbeatAt: OffsetDateTime? -> heartbeatAt != null })
    }

    @Test
    fun `a new session replaces and closes the older one without an offline write`() {
        val old = openSession()
        val fresh = FakeConnection()
        hub.onOpen(sourceUuid, sourceId, fresh)
        assertTrue(old.closed.isNotEmpty())
        // 旧连接的迟到 close 是 no-op：库上只有两次 ONLINE（两次 open），没有任何 OFFLINE
        clock.advanceBy(Duration.ofSeconds(1))
        hub.onClose(sourceUuid, old)
        verify(identitySourceRepository, times(2)).updateTunnelStatus(eq(sourceId), eq(ONLINE), argThat { heartbeatAt: OffsetDateTime? -> heartbeatAt != null })
        verify(identitySourceRepository, never()).updateTunnelStatus(eq(sourceId), eq(OFFLINE), argThat { heartbeatAt: OffsetDateTime? -> heartbeatAt != null })
        // 新会话仍可收发
        val future = hub.request(sourceUuid, BridgeTunnelMethods.SYNC_WRITEBACK, mapOf("k" to "v"), Duration.ofSeconds(5))
        hub.onText(sourceUuid, okResponse(parse(fresh.sent.single())["frame_id"] as String, mapOf("done" to true)))
        assertEquals(mapOf("done" to true), future.getNow(null))
    }

    // ================================ notify ================================

    @Test
    fun `notify sends a frame without registering a pending future`() {
        val connection = openSession()
        hub.notify(sourceUuid, SYNC_TRIGGER_PULL, mapOf("sync_task_uuid" to "t-1", "trigger" to "manual"))
        val frame = parse(connection.sent.single())
        assertEquals(BridgeTunnelFrame.TYPE_RPC_REQUEST, frame["type"])
        assertEquals(SYNC_TRIGGER_PULL, frame["method"])
        // 该 frame_id 无挂起 future → 应答静默忽略（不抛、不写帧）
        hub.onText(sourceUuid, okResponse(frame["frame_id"] as String, emptyMap()))
        assertEquals(1, connection.sent.size)
    }

    @Test
    fun `notify on an offline source is a silent no-op`() {
        hub.notify(sourceUuid, SYNC_TRIGGER_PULL, mapOf("sync_task_uuid" to "t-1"))
    }

    // ================================ secret hygiene ================================

    @Test
    fun `auth verify_password frames never log the payload`() {
        val logger = org.slf4j.LoggerFactory.getLogger(BridgeTunnelHub::class.java) as Logger
        val appender = ListAppender<ILoggingEvent>().apply { start() }
        // 测试环境默认压到 WARN（logback-test.xml）：这里显式开到 DEBUG，
        // 保证 rpc dispatched/ok 日志真的产生并被断言（非空跑）
        logger.level = ch.qos.logback.classic.Level.DEBUG
        // additive=false：事件只进 ListAppender，不透传 root 的 console appender（保持测试 stdout 干净）
        logger.isAdditive = false
        logger.addAppender(appender)
        try {
            val connection = openSession()
            val password = "s3cret-password-value"
            val future = hub.request(sourceUuid, AUTH_VERIFY_PASSWORD, mapOf("username" to "alice", "password" to password), Duration.ofSeconds(5))
            val frameId = parse(connection.sent.single())["frame_id"] as String
            hub.onText(sourceUuid, okResponse(frameId, mapOf("verified" to false)))
            assertTrue(future.isDone)
            // 前置：确实产生了 rpc 日志（断言非空跑，而非日志被压掉）
            assertTrue(appender.list.isNotEmpty(), "expected rpc log events at DEBUG level")
            appender.list.forEach { event ->
                assertFalse(event.formattedMessage.contains(password), "log line leaked the password")
                event.argumentArray?.forEach { argument ->
                    assertFalse(argument.toString().contains(password), "log argument leaked the password")
                }
            }
        } finally {
            logger.detachAndStopAllAppenders()
            logger.level = null
            logger.isAdditive = true
            appender.stop()
        }
    }

    // ================================ wire contract ================================

    @Test
    fun `the wire frame carries exactly the spec keys`() {
        val connection = openSession()
        hub.request(sourceUuid, AUTH_VERIFY_PASSWORD, mapOf("username" to "alice"), Duration.ofSeconds(5))
        assertEquals(setOf("frame_id", "type", "method", "timestamp", "payload"), parse(connection.sent.single()).keys)

        hub.onText(sourceUuid, mapper.writeValueAsString(BridgeTunnelFrame.ping()))
        assertEquals(setOf("type", "timestamp"), parse(connection.sent.last()).keys)
    }

    // ================================ 跨节点 ================================

    @Test
    fun `a request to a remotely held source routes via the source topic and completes via the node inbox`() {
        val remoteRouter = RecordingRouter("node-1", present = true)
        val remoteHub = BridgeTunnelHub(remoteRouter, identitySourceRepository, { }, clock)
        remoteRouter.sink = remoteHub

        val future = remoteHub.request(sourceUuid, AUTH_VERIFY_PASSWORD, mapOf("username" to "alice"), Duration.ofSeconds(5))

        // 无本地会话、presence 在线 → 经源 topic 出站，信封带 replyTo = 本节点
        val (routedUuid, envelope) = remoteRouter.routedToSource.single()
        assertEquals(sourceUuid, routedUuid)
        assertEquals("node-1", envelope.replyToNode)
        assertEquals(AUTH_VERIFY_PASSWORD, envelope.frame.method)

        // 会话持有节点回程：response 信封进入本节点收件箱 → 完成 future
        remoteRouter.sink?.accept(
            BridgeTunnelEnvelope(sourceUuid, null, responseOk(envelope.frame.frameId!!, mapOf("verified" to true))),
        )
        assertTrue(future.isDone)
        assertEquals(mapOf("verified" to true), future.getNow(null))
    }

    @Test
    fun `a cross-node takeover close frame closes the local session without flipping offline`() {
        val remoteRouter = RecordingRouter("node-2")
        val remoteHub = BridgeTunnelHub(remoteRouter, identitySourceRepository, { }, clock)
        val connection = openSession(remoteHub)
        // 新节点（node-1）已接管 presence：本节点 close 流程查 presence 仍在线 → 不回写 offline
        remoteRouter.present = true
        remoteRouter.routeToNode("node-2", BridgeTunnelEnvelope(sourceUuid, "node-1", BridgeTunnelFrame.supersede()))

        remoteRouter.routedToNode.single().second.let { remoteHub.accept(it) }
        assertTrue(connection.closed.isNotEmpty())

        remoteHub.onClose(sourceUuid, connection)
        verify(identitySourceRepository, never()).updateTunnelStatus(eq(sourceId), eq(OFFLINE), argThat { heartbeatAt: OffsetDateTime? -> heartbeatAt != null })
    }

    // ================================ 失败语义（pre-review round） ================================

    @Test
    fun `adapter error response surfaces as BridgeTunnelRemoteException with the adapter code and message`() {
        val connection = openSession()
        val future = hub.request(sourceUuid, AUTH_VERIFY_PASSWORD, mapOf("username" to "alice", "password" to "pw"), Duration.ofSeconds(5))
        val frameId = parse(connection.sent.single())["frame_id"] as String

        hub.onText(sourceUuid, errResponse(frameId, "erp_auth_failed", "口令不匹配"))

        val exception = assertThrows<CompletionException> { future.join() }
        val cause = exception.cause
        assertTrue(cause is BridgeTunnelRemoteException, "cause 应为 BridgeTunnelRemoteException，实际 $cause")
        cause as BridgeTunnelRemoteException
        assertEquals("erp_auth_failed", cause.code)
        assertEquals("口令不匹配", cause.message)
    }

    @Test
    fun `router failure during request yields identity_source_unreachable`() {
        // 投递失败（源 topic publish 抛错）→ identity_source_unreachable，不向外抛裸异常
        val routingRouter = RecordingRouter("node-1", present = true, failRouting = true)
        val routingHub = BridgeTunnelHub(routingRouter, identitySourceRepository, { }, clock)
        val exception = assertThrows<CompletionException> {
            routingHub.request(sourceUuid, AUTH_VERIFY_PASSWORD, mapOf("u" to "a"), Duration.ofSeconds(5)).join()
        }
        val cause = exception.cause
        assertTrue(cause is ProblemException, "cause 应为 ProblemException，实际 $cause")
        assertEquals(IDENTITY_SOURCE_UNREACHABLE.problemCode, (cause as ProblemException).code)

        // presence 查询失败 → 同样 identity_source_unreachable
        val presenceRouter = RecordingRouter("node-1", failPresence = true)
        val presenceHub = BridgeTunnelHub(presenceRouter, identitySourceRepository, { }, clock)
        val exception2 = assertThrows<CompletionException> {
            presenceHub.request(sourceUuid, AUTH_VERIFY_PASSWORD, mapOf("u" to "a"), Duration.ofSeconds(5)).join()
        }
        assertTrue(exception2.cause is ProblemException)
        assertEquals(IDENTITY_SOURCE_UNREACHABLE.problemCode, (exception2.cause as ProblemException).code)
    }

    @Test
    fun `router failure during notify is a logged no-op`() {
        val router = RecordingRouter("node-1", present = true, failRouting = true)
        val failingHub = BridgeTunnelHub(router, identitySourceRepository, { }, clock)
        // 不抛（与离线丢弃同语义）
        failingHub.notify(sourceUuid, SYNC_TRIGGER_PULL, mapOf("sync_task_uuid" to "t-1"))
    }

    @Test
    fun `forwarded frame that never gets a response is forgotten after its retention`() {
        val remoteRouter = RecordingRouter("node-2")
        val remoteHub = BridgeTunnelHub(remoteRouter, identitySourceRepository, { }, clock)
        openSession(remoteHub)
        // node-1 发起、node-2 持有会话：投递到本地连接并记忆回程（不经节点收件箱）
        remoteHub.accept(BridgeTunnelEnvelope(sourceUuid, "node-1", BridgeTunnelFrame.request("f-x", AUTH_VERIFY_PASSWORD, emptyMap())))
        assertTrue(remoteRouter.routedToNode.isEmpty())
        // 保留期（2 分钟）过后响应才到达：发起方 future 早已失败，过期记录不再路由
        clock.advanceBy(Duration.ofMinutes(2).plusSeconds(1))
        remoteHub.onText(sourceUuid, okResponse("f-x", mapOf("done" to true)))
        assertTrue(remoteRouter.routedToNode.isEmpty(), "过期回程记录不应再路由应答")
    }

    @Test
    fun `records of a replaced session are dropped`() {
        val remoteRouter = RecordingRouter("node-2")
        val remoteHub = BridgeTunnelHub(remoteRouter, identitySourceRepository, { }, clock)
        val old = openSession(remoteHub)
        remoteHub.accept(BridgeTunnelEnvelope(sourceUuid, "node-1", BridgeTunnelFrame.request("f-y", AUTH_VERIFY_PASSWORD, emptyMap())))

        // 同源新会话顶替：该源的回程记录全部丢弃
        remoteHub.onOpen(sourceUuid, sourceId, FakeConnection())
        assertTrue(old.closed.isNotEmpty())
        remoteHub.onText(sourceUuid, okResponse("f-y", mapOf("done" to true)))
        assertTrue(remoteRouter.routedToNode.isEmpty(), "被顶替会话的回程记录应已丢弃")
    }

    @Test
    fun `router touch failure does not fail frame handling`() {
        val remoteRouter = RecordingRouter("node-2", failTouch = true)
        val remoteHub = BridgeTunnelHub(remoteRouter, identitySourceRepository, { }, clock)
        val connection = openSession(remoteHub)
        // ping → pong 照常发出
        remoteHub.onText(sourceUuid, mapper.writeValueAsString(BridgeTunnelFrame.ping()))
        assertEquals(BridgeTunnelFrame.TYPE_PONG, parse(connection.sent.single())["type"])
        // 响应 → future 照常完成
        val future = remoteHub.request(sourceUuid, AUTH_VERIFY_PASSWORD, mapOf("u" to "a"), Duration.ofSeconds(5))
        remoteHub.onText(sourceUuid, okResponse(parse(connection.sent.last())["frame_id"] as String, mapOf("ok" to 1)))
        assertEquals(mapOf("ok" to 1), future.getNow(null))
    }

    @Test
    fun `failing online-status write still keeps the session and publishes nothing that escapes`() {
        whenever(identitySourceRepository.updateTunnelStatus(any(), any(), any())).thenThrow(IllegalStateException("db down"))
        val throwingPublisher = ApplicationEventPublisher { throw IllegalStateException("bus down") }
        val router = RecordingRouter("node-1")
        val failingHub = BridgeTunnelHub(router, identitySourceRepository, throwingPublisher, clock)

        // onOpen 正常返回（状态写与事件发布失败都不外抛）
        failingHub.onOpen(sourceUuid, sourceId, FakeConnection())
        assertTrue(failingHub.isOnline(sourceUuid))
    }

    @Test
    fun `one failing session does not abort the ping cycle for the others`() {
        val failing = ThrowingConnection()
        val healthy = FakeConnection()
        hub.onOpen("src-a", 1L, failing)
        hub.onOpen("src-b", 2L, healthy)
        clock.advanceBy(Duration.ofSeconds(1)) // 未 idle 超时 → 走 ping 分支

        hub.pingCycle()

        assertTrue(healthy.sent.isNotEmpty(), "故障会话不应中止其它会话的 ping 探测")
    }

    // ================================ 出站帧大小守卫（Task 11） ================================

    @Test
    fun `request frame larger than the max frame size fails the future with a validation problem`() {
        val tinyHub = BridgeTunnelHub(router, identitySourceRepository, { }, clock, maxFrameSizeBytes = 64)
        val connection = openSession(tinyHub)

        // request 本身不得抛（validation problem 走 failed future）
        val future = tinyHub.request(sourceUuid, ERP_PROXY_INVOKE, mapOf("blob" to "x".repeat(1024)), Duration.ofSeconds(1))

        val exception = assertThrows<CompletionException> { future.join() }
        val cause = exception.cause
        assertTrue(cause is ProblemException, "cause 应为 ProblemException，实际 $cause")
        assertEquals("validation_error", (cause as ProblemException).code)
        assertTrue(connection.sent.isEmpty(), "超限帧不得写到连接")
    }

    @Test
    fun `default max frame size accepts normal request frames`() {
        assertEquals(4194304, BridgeTunnelHub.DEFAULT_MAX_FRAME_SIZE_BYTES)
        val connection = openSession()
        val future = hub.request(sourceUuid, ERP_PROXY_INVOKE, mapOf("k" to "v"), Duration.ofSeconds(5))
        assertFalse(future.isDone, "常规请求帧不应被大小守卫拒绝")
        hub.onText(sourceUuid, okResponse(parse(connection.sent.single())["frame_id"] as String, mapOf("done" to true)))
        assertTrue(future.isDone)
    }
}
