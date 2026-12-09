package net.uiam.core.domain.enums.bridge

import com.fasterxml.jackson.annotation.JsonCreator
import com.fasterxml.jackson.annotation.JsonValue

/**
 * Sidecar 隧道状态（legacy ERP sidecar bridge）
 *
 * 与数据库 identity_identity_sources.tunnel_status 字段对应，存储小写字符串。
 *
 * - online:  WebSocket 隧道已连接
 * - offline: 隧道未连接（拉取/透传/回写通道均不可用）
 *
 * @author UIAM Team
 * @since 1.0.0
 */
enum class BridgeTunnelStatus(val code: String) {

    /** 隧道在线 */
    ONLINE("online"),

    /** 隧道离线 */
    OFFLINE("offline");

    /** 出网 wire 值（REST 标准 R2 §六.5：枚举小写；@JsonValue 单一序列化出口） */
    @JsonValue
    fun wireValue(): String = code

    companion object {

        @JsonCreator(mode = JsonCreator.Mode.DELEGATING)
        @JvmStatic
        fun fromWire(value: String?): BridgeTunnelStatus? {
            if (value.isNullOrBlank()) return null
            return entries.find { it.wireValue().equals(value, ignoreCase = true) }
                ?: entries.find { it.name.equals(value, ignoreCase = true) }
        }
    }
}
