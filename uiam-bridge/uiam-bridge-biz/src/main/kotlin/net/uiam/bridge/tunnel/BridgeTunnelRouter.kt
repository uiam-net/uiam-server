package net.uiam.bridge.tunnel

/**
 * 隧道路由器（legacy ERP sidecar bridge）：会话呈现（presence）与跨节点投递。
 *
 * - [onSessionOpened]/[onSessionClosed]：维护本节点持有的会话呈现——本地路由是
 *   进程内 map；Redisson 路由写 presence key `uiam:bridge:tunnel:presence:{sourceUuid}`
 *   （值 = 节点 id，TTL [PRESENCE_TTL]）并订/退源 topic
 *   `uiam:bridge:tunnel:{sourceUuid}`；open 时若 presence 已被其它节点持有，
 *   向旧持有者的节点 topic 投递 close 控制帧（跨节点顶替，旧会话必须被关闭）；
 * - [routeToSource]：向持有该源会话的节点投递信封；
 * - [routeToNode]：向指定节点的收件箱（`uiam:bridge:tunnel:node:{nodeId}`）投递
 *   信封（跨节点 rpc_response 回程 / close 控制帧）；
 * - [touch]：入站帧刷新呈现 TTL（值仍是本节点 id，绝不覆盖他节点的呈现）；
 * - [isPresent]：该源当前是否被任一节点呈现（对账器据此回写 offline；
 *   close 流程据此避免把已被新节点呈现的源翻成 offline）。
 *
 * 路由器把所有命中的信封交给 [sink]（Hub 实现）进入本地分发。
 *
 * @author UIAM Team
 */
interface BridgeTunnelRouter {

    /** 本节点 id（随机于进程启动；跨节点路由的收件箱地址） */
    val nodeId: String

    /** 本节点开始呈现该源（注册本地投递 + 写 presence + 订阅源 topic + 跨节点顶替） */
    fun onSessionOpened(sourceUuid: String)

    /** 本节点停止呈现该源（退订 + 仅当 presence 仍指向本节点时删除） */
    fun onSessionClosed(sourceUuid: String)

    /** 向持有该源会话的节点投递信封（无呈现者时静默丢弃） */
    fun routeToSource(sourceUuid: String, envelope: BridgeTunnelEnvelope)

    /** 向指定节点的收件箱投递信封 */
    fun routeToNode(nodeId: String, envelope: BridgeTunnelEnvelope)

    /** 入站帧心跳：刷新该源的呈现 TTL（不动其它节点的呈现） */
    fun touch(sourceUuid: String)

    /** 该源当前是否被任一节点呈现（本地路由 = 本节点；Redisson 路由 = presence key 存活） */
    fun isPresent(sourceUuid: String): Boolean

    companion object {

        /** presence TTL / 本地会话 idle 过期（与 Hub IDLE_TIMEOUT 一致的 75 秒） */
        val PRESENCE_TTL: java.time.Duration = java.time.Duration.ofSeconds(75)
    }
}

/**
 * 路由器本地投递出口：命中本节点的信封（源 topic 订阅回调、节点收件箱回调、
 * 本地会话直投）都经此进入 Hub 分发（[BridgeTunnelHub.accept]）。
 *
 * @author UIAM Team
 */
fun interface BridgeTunnelEnvelopeSink {

    /** 分发一个命中本节点的信封 */
    fun accept(envelope: BridgeTunnelEnvelope)
}
