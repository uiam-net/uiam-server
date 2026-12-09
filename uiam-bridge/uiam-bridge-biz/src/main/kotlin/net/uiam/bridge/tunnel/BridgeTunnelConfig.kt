package net.uiam.bridge.tunnel

import org.springframework.beans.factory.annotation.Value
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.web.socket.config.annotation.EnableWebSocket
import org.springframework.web.socket.config.annotation.WebSocketConfigurer
import org.springframework.web.socket.config.annotation.WebSocketHandlerRegistry
import org.springframework.web.socket.server.standard.ServletServerContainerFactoryBean

/**
 * 隧道 WebSocket 装配（legacy ERP sidecar bridge）。
 *
 * - 项目首个 `@EnableWebSocket`（此前工程无任何 WS 配置）；握手走默认同源策略
 *   （无 `Origin` 头的请求放行，Sidecar 拨号即此形态）；
 * - 注册处理器到 `/v1/bridge/sources/{sourceUuid}/tunnel`——路由位于
 *   [net.uiam.bridge.controller.BridgeRuntimeController] 同一路径命名空间下，
 *   鉴权复用 `/v1` 前缀的 authenticated() 规则（SecurityConfig 不改），源强绑定在
 *   [BridgeTunnelHandshakeInterceptor]；
 * - WS 容器（Task 11 入站帧大小修复）：Tomcat 服务端默认文本消息缓冲 8 KiB
 *   （`org.apache.tomcat.websocket.DEFAULT_BUFFER_SIZE`，8192），`erp.proxy_invoke`
 *   应答携带超过 ~8 KB 的 ERP 数据时入站装配即 1009 TOO_BIG 撕掉会话。
 *   [bridgeServletServerContainer] 把文本缓冲上限提到
 *   `uiam.bridge.tunnel.max-frame-size-bytes`（默认 4 MiB，与 Hub 出站守卫同源）；
 *   二进制缓冲保持小值（隧道帧全是文本 JSON）；idle 超时不设（Hub 自身 75 秒逻辑）；
 * - **路由器 bean 不在本类**：`bridgeTunnelRouter`（与 [newBridgeTunnelNodeId] 节点 id）在
 *   [BridgeTunnelRouterConfig]（无构造依赖的独立 @Configuration）——本类构造器要
 *   `handler`（→ Hub → router），同类的 @Bean 方法会把「配置类实例」拉进
 *   hub→router→config→handler→hub 构造环（Task 12 E2E 首跑实证，见该类 KDoc）。
 *
 * @author UIAM Team
 */
@Configuration
@EnableWebSocket
open class BridgeTunnelConfig(
    private val handler: BridgeTunnelWebSocketHandler,
    private val handshakeInterceptor: BridgeTunnelHandshakeInterceptor,
) : WebSocketConfigurer {

    companion object {
        /** 二进制消息缓冲保持小值（= Tomcat 默认；隧道帧全是文本 JSON） */
        const val TUNNEL_BINARY_BUFFER_SIZE = 8192
    }

    /** WS 容器缓冲上限（Task 11）：入站 rpc_response 文本帧按 max-frame-size 放行 */
    @Bean
    open fun bridgeServletServerContainer(
        @Value("\${uiam.bridge.tunnel.max-frame-size-bytes:4194304}") maxFrameSizeBytes: Int,
    ): ServletServerContainerFactoryBean =
        ServletServerContainerFactoryBean().apply {
            setMaxTextMessageBufferSize(maxFrameSizeBytes)
            setMaxBinaryMessageBufferSize(TUNNEL_BINARY_BUFFER_SIZE)
        }

    override fun registerWebSocketHandlers(registry: WebSocketHandlerRegistry) {
        registry.addHandler(handler, "/v1/bridge/sources/{sourceUuid}/tunnel")
            .addInterceptors(handshakeInterceptor)
    }
}
