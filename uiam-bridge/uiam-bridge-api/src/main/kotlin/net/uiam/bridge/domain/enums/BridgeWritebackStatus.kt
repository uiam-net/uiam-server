package net.uiam.bridge.domain.enums

import com.fasterxml.jackson.annotation.JsonCreator
import com.fasterxml.jackson.annotation.JsonValue

/**
 * 回写事件状态（legacy ERP sidecar bridge，阶段 3 Outbox）
 *
 * 与数据库 identity_source_writeback_outbox.status 字段对应，存储小写字符串。
 *
 * - pending:     待投递（含重试窗口内的事件）
 * - delivered:   Sidecar 已回执 applied=true
 * - dead_letter: 重试耗尽进入死信（人工介入）
 *
 * @author UIAM Team
 * @since 1.0.0
 */
enum class BridgeWritebackStatus(val code: String) {

    /** 待投递 */
    PENDING("pending"),

    /** 已投递（回执 applied=true） */
    DELIVERED("delivered"),

    /** 死信（重试耗尽） */
    DEAD_LETTER("dead_letter");

    /** 出网 wire 值（REST 标准 R2 §六.5：枚举小写；@JsonValue 单一序列化出口） */
    @JsonValue
    fun wireValue(): String = code

    companion object {

        @JsonCreator(mode = JsonCreator.Mode.DELEGATING)
        @JvmStatic
        fun fromWire(value: String?): BridgeWritebackStatus? {
            if (value.isNullOrBlank()) return null
            return entries.find { it.wireValue().equals(value, ignoreCase = true) }
                ?: entries.find { it.name.equals(value, ignoreCase = true) }
        }
    }
}
