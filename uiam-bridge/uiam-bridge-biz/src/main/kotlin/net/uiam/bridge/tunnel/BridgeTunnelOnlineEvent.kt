package net.uiam.bridge.tunnel

/**
 * Sidecar 隧道上线事件（legacy ERP sidecar bridge）。
 *
 * Hub 在会话建立并把源置 `online` 后发布；[net.uiam.bridge.sync.BridgeTunnelWakeUp]
 * 监听后收割超时 pending 并把存活 pending 以 `sync.trigger_pull` 通知 Sidecar。
 *
 * @author UIAM Team
 */
data class BridgeTunnelOnlineEvent(

    /** 上线身份源 uuid */
    val sourceUuid: String,
)
