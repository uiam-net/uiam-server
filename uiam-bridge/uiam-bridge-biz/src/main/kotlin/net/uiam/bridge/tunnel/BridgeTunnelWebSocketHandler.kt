package net.uiam.bridge.tunnel

import org.slf4j.LoggerFactory
import org.springframework.stereotype.Component
import org.springframework.web.socket.CloseStatus
import org.springframework.web.socket.TextMessage
import org.springframework.web.socket.WebSocketSession
import org.springframework.web.socket.handler.TextWebSocketHandler

/**
 * 隧道 WebSocket 处理器（legacy ERP sidecar bridge）。
 *
 * 把 `WebSocketSession` 生命周期回调翻译成 [BridgeTunnelHub] 调用：
 * - 握手 attributes 里的源内部 id（[BridgeTunnelHandshakeInterceptor] 在
 *   `requireBound` 后写入）直接取用——WebSocket 线程无 RequestContext，
 *   不得再带租户上下文查库；
 * - 连接适配器在会话建立时创建并暂存进 session attributes，close 回调取出
 *   同一实例（Hub 的连接同一性守卫依赖「每会话一实例」）。
 *
 * @author UIAM Team
 */
@Component
open class BridgeTunnelWebSocketHandler(
    private val hub: BridgeTunnelHub,
) : TextWebSocketHandler() {

    /** `WebSocketSession` 适配 [BridgeTunnelConnection]；发送串行化（WS 会话不允许并发 send） */
    private class WebSocketSessionConnection(private val session: WebSocketSession) : BridgeTunnelConnection {

        private val sendLock = Any()

        override fun sendText(text: String) {
            try {
                synchronized(sendLock) { session.sendMessage(TextMessage(text)) }
            } catch (ex: Exception) {
                // 会话正在关闭/已关闭时的发送失败不外抛（顶替与 idle 关闭的竞态属正常路径）
                logger.debug("bridge tunnel send failed: uri={} reason={}", session.uri, ex.message)
            }
        }

        override fun close(status: CloseStatus) {
            runCatching { session.close(status) }
                .onFailure { logger.debug("bridge tunnel close failed: uri={} reason={}", session.uri, it.message) }
        }
    }

    override fun afterConnectionEstablished(session: WebSocketSession) {
        val context = sessionContext(session)
        val connection = WebSocketSessionConnection(session)
        if (context == null) {
            connection.close(CloseStatus.SERVER_ERROR)
            return
        }
        val (sourceUuid, sourceId) = context
        session.attributes[ATTR_CONNECTION] = connection
        hub.onOpen(sourceUuid, sourceId, connection)
    }

    override fun handleTextMessage(session: WebSocketSession, message: TextMessage) {
        val sourceUuid = sessionContext(session)?.first ?: return
        hub.onText(sourceUuid, message.payload)
    }

    override fun afterConnectionClosed(session: WebSocketSession, status: CloseStatus) {
        val context = sessionContext(session) ?: return
        val connection = session.attributes[ATTR_CONNECTION] as? BridgeTunnelConnection ?: return
        hub.onClose(context.first, connection)
    }

    /** 会话上下文：握手拦截器写入的 sourceUuid + 源内部 id */
    private fun sessionContext(session: WebSocketSession): Pair<String, Long>? {
        val sourceUuid = session.attributes[BridgeTunnelHandshakeInterceptor.ATTR_SOURCE_UUID] as? String
        val sourceId = session.attributes[BridgeTunnelHandshakeInterceptor.ATTR_SOURCE_ID] as? Long
        if (sourceUuid.isNullOrBlank() || sourceId == null) {
            logger.warn("bridge tunnel session missing source context: uri={}", session.uri)
            return null
        }
        return sourceUuid to sourceId
    }

    companion object {
        private val logger = LoggerFactory.getLogger(BridgeTunnelWebSocketHandler::class.java)

        /** 暂存连接适配器，保证 close 回调与建立回调拿到同一实例 */
        private const val ATTR_CONNECTION = "uiam.bridge.tunnel.connection"
    }
}
