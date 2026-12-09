package net.uiam.bridge.tunnel

import com.fasterxml.jackson.annotation.JsonProperty

/**
 * 节点间路由信封（legacy ERP sidecar bridge，不出 Sidecar socket）。
 *
 * Hub → 节点 topic（`uiam:bridge:tunnel:{sourceUuid}` / `uiam:bridge:tunnel:node:{nodeId}`）
 * 的消息单位：JSON 序列化后在 RTopic（StringCodec）上流转，接收方节点解回本对象。
 *
 * - [sourceUuid]：目标源（会话持有节点据此投递到本地连接）；
 * - [replyToNode]：rpc_request 发起方节点 id（持有会话的节点回 `rpc_response` 时照此路由回）；
 *   本节点自发自收（replyTo == 本节点）时不入转发记忆；
 * - [frame]：wire 帧（[BridgeTunnelFrame]），close 控制帧也经此信封跨节点投递。
 *
 * @author UIAM Team
 */
data class BridgeTunnelEnvelope(

    /** 目标身份源 uuid */
    @field:JsonProperty("source_uuid")
    val sourceUuid: String,

    /** rpc_request 发起方节点 id（跨节点应答路由用；同节点投递为 null/本节点） */
    @field:JsonProperty("reply_to_node")
    val replyToNode: String? = null,

    /** wire 帧 */
    @field:JsonProperty("frame")
    val frame: BridgeTunnelFrame,
)
