package net.uiam.bridge.tunnel

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import net.uiam.bridge.tunnel.BridgeTunnelHub.Companion.DEFAULT_MAX_FRAME_SIZE_BYTES

/**
 * BridgeTunnelConfig 的 WS 容器装配单测（Task 11 入站帧大小修复）：
 *
 * - `bridgeServletServerContainer` 把文本消息缓冲上限提到
 *   `uiam.bridge.tunnel.max-frame-size-bytes`（默认 4 MiB）——Tomcat 默认 8 KiB
 *   会在 erp.proxy_invoke 大应答（>8 KB）入站时以 1009 TOO_BIG 撕掉隧道会话；
 * - 二进制缓冲保持小值（隧道帧全是文本 JSON）；idle 超时不设（Hub 自身 75 秒逻辑）。
 *
 * 容器对入站大帧的真实放行由后续 E2E 任务经真实内嵌容器验证；此处只钉
 * factory bean 的属性映射（该 seam 不需要 ServletContext）。
 *
 * @author UIAM Team
 */
class BridgeTunnelConfigTest {

    private val config = BridgeTunnelConfig(
        mock(BridgeTunnelWebSocketHandler::class.java),
        mock(BridgeTunnelHandshakeInterceptor::class.java),
    )

    @Test
    fun `container bean raises the text buffer to the configured max frame size`() {
        val container = config.bridgeServletServerContainer(DEFAULT_MAX_FRAME_SIZE_BYTES)

        assertEquals(DEFAULT_MAX_FRAME_SIZE_BYTES, container.maxTextMessageBufferSize)
        assertEquals(BridgeTunnelConfig.TUNNEL_BINARY_BUFFER_SIZE, container.maxBinaryMessageBufferSize)
        assertNull(container.maxSessionIdleTimeout, "idle 超时交给 Hub 的 75 秒逻辑")
    }

    @Test
    fun `a smaller configured frame size is honored`() {
        val container = config.bridgeServletServerContainer(65536)

        assertEquals(65536, container.maxTextMessageBufferSize)
    }
}
