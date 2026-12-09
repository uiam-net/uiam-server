package net.uiam.bridge.tunnel

import com.fasterxml.jackson.annotation.JsonInclude
import com.fasterxml.jackson.annotation.JsonProperty
import java.time.OffsetDateTime
import java.time.format.DateTimeFormatter

/**
 * Sidecar 反向隧道 wire 帧（legacy ERP sidecar bridge）。
 *
 * 文本帧 JSON，key 集合按帧类型严格收敛（`@JsonInclude(NON_NULL)` +
 * 全字段默认值，反序列化对缺失 key 宽容、序列化按类型恰好出 spec key）：
 *
 * ```
 * { "frame_id", "type": "rpc_request",  "method", "timestamp", "payload" }
 * { "frame_id", "type": "rpc_response", "timestamp", "ok": true,  "payload" }
 * { "frame_id", "type": "rpc_response", "timestamp", "ok": false, "error" }
 * {             "type": "ping"|"pong",  "timestamp" }
 * ```
 *
 * [TYPE_CLOSE] 是节点间控制帧（新节点接管源后踢旧会话），只经
 * [BridgeTunnelEnvelope] 在节点 topic 间流转，永不写给 Sidecar socket。
 *
 * 帧文本/载荷携带明文口令（auth.verify_password），Hub 层严禁入日志。
 *
 * @author UIAM Team
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
data class BridgeTunnelFrame(

    /** RPC 关联 id（request/response 成对；ping/pong/close 无） */
    @field:JsonProperty("frame_id")
    val frameId: String? = null,

    /** 帧类型（见 [TYPE_RPC_REQUEST] 等常量） */
    @field:JsonProperty("type")
    val type: String = "",

    /** RPC 方法名（仅 rpc_request） */
    @field:JsonProperty("method")
    val method: String? = null,

    /** ISO-8601 时间戳 */
    @field:JsonProperty("timestamp")
    val timestamp: String = "",

    /** RPC 载荷（仅 rpc_request / 成功的 rpc_response） */
    @field:JsonProperty("payload")
    val payload: Map<String, Any?>? = null,

    /** rpc_response 结果位 */
    @field:JsonProperty("ok")
    val ok: Boolean? = null,

    /** rpc_response 失败明细（adapter 错误码原样透传，不映射 ErrorCodeEnum） */
    @field:JsonProperty("error")
    val error: BridgeTunnelFrameError? = null,
) {

    companion object {

        const val TYPE_RPC_REQUEST = "rpc_request"
        const val TYPE_RPC_RESPONSE = "rpc_response"
        const val TYPE_PING = "ping"
        const val TYPE_PONG = "pong"

        /** 节点间控制帧：旧节点收到后关闭本地的旧会话（不出 Sidecar socket） */
        const val TYPE_CLOSE = "close"

        /** ISO-8601 出网时间戳 */
        fun nowTimestamp(): String = DateTimeFormatter.ISO_OFFSET_DATE_TIME.format(OffsetDateTime.now())

        /** 出站 RPC 请求帧（request 与 notify 共用 type=rpc_request，notify 无挂起 future） */
        fun request(frameId: String, method: String, payload: Map<String, Any?>): BridgeTunnelFrame =
            BridgeTunnelFrame(
                frameId = frameId,
                type = TYPE_RPC_REQUEST,
                method = method,
                timestamp = nowTimestamp(),
                payload = payload,
            )

        /** 入站 ping 的应答 */
        fun pong(): BridgeTunnelFrame = BridgeTunnelFrame(type = TYPE_PONG, timestamp = nowTimestamp())

        /** 心跳探测（Sidecar 按约定回 pong） */
        fun ping(): BridgeTunnelFrame = BridgeTunnelFrame(type = TYPE_PING, timestamp = nowTimestamp())

        /** 节点间控制帧：接管方通知旧持有节点关闭旧会话 */
        fun supersede(): BridgeTunnelFrame = BridgeTunnelFrame(type = TYPE_CLOSE, timestamp = nowTimestamp())

        /** 测试/契约侧构造成功应答（Sidecar 出网帧的镜像） */
        fun responseOk(frameId: String, payload: Map<String, Any?>): BridgeTunnelFrame =
            BridgeTunnelFrame(
                frameId = frameId,
                type = TYPE_RPC_RESPONSE,
                timestamp = nowTimestamp(),
                ok = true,
                payload = payload,
            )

        /** 测试/契约侧构造失败应答（adapter 错误码原样携带） */
        fun responseError(frameId: String, code: String, message: String?): BridgeTunnelFrame =
            BridgeTunnelFrame(
                frameId = frameId,
                type = TYPE_RPC_RESPONSE,
                timestamp = nowTimestamp(),
                ok = false,
                error = BridgeTunnelFrameError(code = code, message = message),
            )
    }
}

/**
 * rpc_response 失败明细（`ok: false` 时的 `error` 对象）。
 *
 * adapter 错误码/文案原样透传（[BridgeTunnelRemoteException] 承载），不做 UIAM 错误码映射。
 *
 * @author UIAM Team
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
data class BridgeTunnelFrameError(

    /** adapter 侧业务码（原样透传） */
    @field:JsonProperty("code")
    val code: String,

    /** adapter 侧文案（原样透传） */
    @field:JsonProperty("message")
    val message: String? = null,
)
