package net.uiam.bridge.domain.enums

import com.fasterxml.jackson.annotation.JsonCreator
import com.fasterxml.jackson.annotation.JsonValue

/**
 * 同步任务触发类型（legacy ERP sidecar bridge）
 *
 * 与数据库 identity_source_sync_tasks.trigger_type 字段对应，存储小写字符串。
 *
 * - scheduled: 定时调度
 * - manual:    管理端手动触发（POST /admv1/identity-sources/{uuid}/sync-tasks）
 * - startup:   Sidecar 启动即拉全量
 *
 * @author UIAM Team
 * @since 1.0.0
 */
enum class BridgeSyncTriggerType(val code: String) {

    /** 定时调度 */
    SCHEDULED("scheduled"),

    /** 管理端手动触发 */
    MANUAL("manual"),

    /** Sidecar 启动即拉全量 */
    STARTUP("startup");

    /** 出网 wire 值（REST 标准 R2 §六.5：枚举小写；@JsonValue 单一序列化出口） */
    @JsonValue
    fun wireValue(): String = code

    companion object {

        @JsonCreator(mode = JsonCreator.Mode.DELEGATING)
        @JvmStatic
        fun fromWire(value: String?): BridgeSyncTriggerType? {
            if (value.isNullOrBlank()) return null
            return entries.find { it.wireValue().equals(value, ignoreCase = true) }
                ?: entries.find { it.name.equals(value, ignoreCase = true) }
        }
    }
}
