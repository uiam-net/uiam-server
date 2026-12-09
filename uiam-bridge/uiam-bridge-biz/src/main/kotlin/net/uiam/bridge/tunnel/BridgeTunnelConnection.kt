package net.uiam.bridge.tunnel

import org.springframework.web.socket.CloseStatus

/**
 * 隧道连接抽象（legacy ERP sidecar bridge）。
 *
 * 把 `WebSocketSession` 的发送/关闭从 Hub 的会话簿记中隔离出来：
 * 单测用记录帧的 fake 实现，生产由 [BridgeTunnelWebSocketHandler] 提供
 * `WebSocketSession` 适配。实例同一性（`!==`）是 Hub 判别过期会话
 * （被新会话顶替后的迟到 close）的依据，实现类必须每会话一实例。
 *
 * @author UIAM Team
 */
interface BridgeTunnelConnection {

    /** 发送文本帧（实现需串行化，规避同一 WS 会话的并发 send） */
    fun sendText(text: String)

    /** 关闭连接（idle 超时 / 新会话顶替 / 节点间接管控制帧） */
    fun close(status: CloseStatus)
}
