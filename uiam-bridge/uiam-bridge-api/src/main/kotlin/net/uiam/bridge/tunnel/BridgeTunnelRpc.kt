package net.uiam.bridge.tunnel

import java.time.Duration
import java.util.concurrent.CompletableFuture

/**
 * Sidecar 反向隧道 RPC 出口（legacy ERP sidecar bridge）。
 *
 * 向已拨入的 Sidecar 隧道推送 RPC：`request` 注册挂起 future 等待匹配的
 * `rpc_response`（超时/源不在线一律以 `ProblemException(identity_source_unreachable)`
 * 异常完成，调用方 `join()` 后经 `CompletionException` 解包）；`notify` 是
 * fire-and-forget（`sync.trigger_pull` 等通知场景，无挂起 future，离线静默丢弃）。
 *
 * adapter 业务失败（`rpc_response` 的 `ok:false`）以 [BridgeTunnelRemoteException]
 * 完成 future，携带 adapter 错误码/文案原样，不映射 UIAM ErrorCodeEnum。
 *
 * @author UIAM Team
 */
interface BridgeTunnelRpc {

    /** 源的 Sidecar 隧道当前是否在线（本节点持有会话，或任一节点在 presence 中呈现该源） */
    fun isOnline(sourceUuid: String): Boolean

    /**
     * 发送 rpc_request 并等待匹配的 rpc_response。
     *
     * @param sourceUuid 身份源 uuid
     * @param method RPC 方法名（[BridgeTunnelMethods] 常量）
     * @param payload RPC 载荷（auth.verify_password 场景含明文口令，严禁入日志）
     * @param timeout 等待应答上限（超时以 identity_source_unreachable 失败完成）
     * @return rpc_response 的 payload（失败/超时/离线异常完成）
     */
    fun request(
        sourceUuid: String,
        method: String,
        payload: Map<String, Any?>,
        timeout: Duration,
    ): CompletableFuture<Map<String, Any?>>

    /** 发送通知帧（无挂起 future；源离线静默丢弃） */
    fun notify(sourceUuid: String, method: String, payload: Map<String, Any?>)
}

/**
 * adapter 侧业务失败（`rpc_response` 的 `ok:false`）。
 *
 * [code]/message 为 adapter `error` 对象原样值，不做 UIAM 错误码映射——
 * 透传认证等场景调用方按 adapter 契约自行判定（如口令不匹配）。
 *
 * @author UIAM Team
 */
class BridgeTunnelRemoteException(
    /** adapter 错误码（error.code 原样） */
    val code: String,
    /** adapter 文案（error.message 原样） */
    message: String,
) : RuntimeException(message)
