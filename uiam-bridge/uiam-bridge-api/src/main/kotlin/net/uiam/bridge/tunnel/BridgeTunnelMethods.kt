package net.uiam.bridge.tunnel

/**
 * Sidecar 反向隧道 RPC 方法名常量（legacy ERP sidecar bridge）。
 *
 * UIAM 通过反向 WebSocket 隧道向 Sidecar 推送的 RPC 方法全集；调用方在
 * [BridgeTunnelRpc.request] 时自带超时（auth.verify_password 5000ms、
 * erp.proxy_invoke / sync.writeback 30000ms），本对象只钉方法名 wire 值。
 *
 * @author UIAM Team
 */
object BridgeTunnelMethods {

    /** ERP 侧口令校验代理（明文口令，严禁入日志） */
    const val AUTH_VERIFY_PASSWORD = "auth.verify_password"

    /** ERP 调用代理（透传认证场景的任意 ERP 动作） */
    const val ERP_PROXY_INVOKE = "erp.proxy_invoke"

    /** 回写 ERP（writeback outbox 执行） */
    const val SYNC_WRITEBACK = "sync.writeback"

    /** 通知 Sidecar 拉取同步任务（notify-only，无挂起 future） */
    const val SYNC_TRIGGER_PULL = "sync.trigger_pull"
}
