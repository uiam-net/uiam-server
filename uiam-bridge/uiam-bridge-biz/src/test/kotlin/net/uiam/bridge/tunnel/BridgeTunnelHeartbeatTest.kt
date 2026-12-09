package net.uiam.bridge.tunnel

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.mockito.Mockito.times
import org.mockito.Mockito.verify
import org.mockito.kotlin.argThat
import org.mockito.kotlin.argumentCaptor
import org.mockito.kotlin.eq
import org.mockito.kotlin.never
import org.mockito.kotlin.whenever
import org.springframework.web.socket.CloseStatus
import net.uiam.core.domain.entity.IdentitySourceEntity
import net.uiam.core.domain.enums.bridge.BridgeTunnelStatus.OFFLINE
import net.uiam.core.domain.enums.bridge.BridgeTunnelStatus.ONLINE
import net.uiam.core.repository.IdentitySourceRepository
import tools.jackson.databind.json.JsonMapper
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.OffsetDateTime
import java.time.ZoneId
import java.time.ZoneOffset

/**
 * BridgeTunnelHeartbeat 单测（时钟可推进；@Scheduled 方法直调，无调度器）：
 *
 * - ping 周期：idle 超 75 秒的会话被关闭；响应及时的会话保留并按 15 秒节流
 *   把心跳落库（tunnel_status=online 且 last_heartbeat_at 非空）；
 * - 状态对账：`listOnlineSidecarSources()` 中已无任何节点呈现的源回写 offline
 *   （last_heartbeat_at 非空）；仍被呈现的源不动（绝不翻转他节点的呈现）。
 *
 * @author UIAM Team
 */
class BridgeTunnelHeartbeatTest {

    private class MutableClock(var instant: Instant = Instant.parse("2026-12-06T00:00:00Z")) : Clock() {
        override fun getZone(): ZoneId = ZoneOffset.UTC
        override fun withZone(zone: ZoneId?): Clock = this
        override fun instant(): Instant = instant
        fun advanceBy(duration: Duration) {
            instant = instant.plus(duration)
        }
    }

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

    private val identitySourceRepository = mock(IdentitySourceRepository::class.java)
    private val clock = MutableClock()
    private val mapper: JsonMapper = JsonMapper.builder().findAndAddModules().build()

    private val sourceUuid = "01980000-0000-7000-8000-00000000aa01"

    private val router = LocalBridgeTunnelRouter("node-1")
    private val hub = BridgeTunnelHub(router, identitySourceRepository, { }, clock)
    private val heartbeat = BridgeTunnelHeartbeat(hub, router, identitySourceRepository)

    init {
        router.bindSink(hub)
    }

    private fun openSession(sourceId: Long): FakeConnection {
        val connection = FakeConnection()
        hub.onOpen(sourceUuid, sourceId, connection)
        connection.sent.clear()
        return connection
    }

    private fun source(id: Long, uuid: String, heartbeatAt: Instant) = IdentitySourceEntity(
        id = id,
        uuid = uuid,
        tenantId = 1L,
        name = "老 ERP",
        code = "legacy-erp-$id",
        type = IdentitySourceRepository.SOURCE_TYPE_SIDECAR,
        status = 1,
        tunnelStatus = ONLINE,
        lastHeartbeatAt = heartbeatAt.atOffset(ZoneOffset.UTC),
    )

    @Test
    fun `idle session without pong is closed after 75 seconds`() {
        val connection = openSession(1L)
        clock.advanceBy(Duration.ofSeconds(76))
        heartbeat.pingCycle()
        assertTrue(connection.closed.isNotEmpty())
        assertTrue(connection.sent.isEmpty())
    }

    @Test
    fun `responsive session is kept and its heartbeat persisted`() {
        val connection = openSession(1L)
        // 会话响应及时：入站帧后 16 秒做 ping 周期
        clock.advanceBy(Duration.ofSeconds(5))
        hub.onText(sourceUuid, mapper.writeValueAsString(BridgeTunnelFrame.ping()))
        clock.advanceBy(Duration.ofSeconds(11))
        heartbeat.pingCycle()
        assertTrue(connection.closed.isEmpty())
        // 发出了 ping 探测帧
        assertEquals(BridgeTunnelFrame.TYPE_PING, mapper.readValue(connection.sent.last(), Map::class.java)["type"])
        // open + 本周期两次 ONLINE 落库（15 秒节流放行），last_heartbeat_at 非空
        verify(identitySourceRepository, times(2)).updateTunnelStatus(eq(1L), eq(ONLINE), argThat { heartbeatAt: OffsetDateTime? -> heartbeatAt != null })
    }

    @Test
    fun `online sources without live presence are flipped to offline`() {
        val presented = source(1L, "01980000-0000-7000-8000-00000000aa01", Instant.parse("2026-12-05T23:59:00Z"))
        val orphan = source(2L, "01980000-0000-7000-8000-00000000aa02", Instant.parse("2026-12-05T23:30:00Z"))
        whenever(identitySourceRepository.listOnlineSidecarSources()).thenReturn(listOf(presented, orphan))
        // presented：本节点持有其会话（呈现中）；orphan：无任何节点呈现
        openSession(1L)

        heartbeat.reconcileTunnelStatus()

        // orphan → offline，且 last_heartbeat_at 非空（沿用该源既有心跳时刻）
        val heartbeatCaptor = argumentCaptor<OffsetDateTime>()
        verify(identitySourceRepository).updateTunnelStatus(eq(2L), eq(OFFLINE), heartbeatCaptor.capture())
        assertNotNull(heartbeatCaptor.firstValue)
        // presented 不动
        verify(identitySourceRepository, never()).updateTunnelStatus(eq(1L), eq(OFFLINE), argThat { heartbeatAt: OffsetDateTime? -> heartbeatAt != null })
    }
}
