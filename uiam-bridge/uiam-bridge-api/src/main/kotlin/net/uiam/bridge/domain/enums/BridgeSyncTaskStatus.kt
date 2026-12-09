package net.uiam.bridge.domain.enums

import com.fasterxml.jackson.annotation.JsonCreator
import com.fasterxml.jackson.annotation.JsonValue

/**
 * 同步任务状态（legacy ERP sidecar bridge）
 *
 * 与数据库 identity_source_sync_tasks.status 字段对应，存储小写字符串。
 *
 * - pending:       已创建待 Sidecar 领取
 * - running:       Sidecar 已领取执行中（attach batch 时进入）
 * - succeeded:     全部实体批次成功
 * - partial_failed: 部分实体失败（逐条错误明细随批次响应回执）
 * - failed:        整体失败（隧道断开/超时被 expireStale 收割等）
 *
 * @author UIAM Team
 * @since 1.0.0
 */
enum class BridgeSyncTaskStatus(val code: String) {

    /** 已创建待 Sidecar 领取 */
    PENDING("pending"),

    /** 执行中 */
    RUNNING("running"),

    /** 全部成功 */
    SUCCEEDED("succeeded"),

    /** 部分失败 */
    PARTIAL_FAILED("partial_failed"),

    /** 整体失败 */
    FAILED("failed");

    /** 出网 wire 值（REST 标准 R2 §六.5：枚举小写；@JsonValue 单一序列化出口） */
    @JsonValue
    fun wireValue(): String = code

    companion object {

        @JsonCreator(mode = JsonCreator.Mode.DELEGATING)
        @JvmStatic
        fun fromWire(value: String?): BridgeSyncTaskStatus? {
            if (value.isNullOrBlank()) return null
            return entries.find { it.wireValue().equals(value, ignoreCase = true) }
                ?: entries.find { it.name.equals(value, ignoreCase = true) }
        }
    }
}
