package net.uiam.core.domain.enums.bridge

import com.fasterxml.jackson.annotation.JsonCreator
import com.fasterxml.jackson.annotation.JsonValue

/**
 * 主权模式（legacy ERP sidecar bridge）
 *
 * 与数据库 identity_identity_sources.sovereignty_mode 字段对应，存储小写字符串。
 *
 * - erp_master: 主权在 ERP 源（源端数据为准，UIAM 侧对象只读）
 * - hybrid:     混合主权（双向协同，回写目标）
 * - uiam_master: 主权在 UIAM（本地对象为准，停跑源端拉取）
 *
 * @author UIAM Team
 * @since 1.0.0
 */
enum class SovereigntyMode(val code: String) {

    /** 主权在 ERP 源 —— 源端托管，UIAM 侧只读 */
    ERP_MASTER("erp_master"),

    /** 混合主权 —— 双向协同 */
    HYBRID("hybrid"),

    /** 主权在 UIAM —— 本地为准 */
    UIAM_MASTER("uiam_master");

    /** 出网 wire 值（REST 标准 R2 §六.5：枚举小写；@JsonValue 单一序列化出口） */
    @JsonValue
    fun wireValue(): String = code

    companion object {

        @JsonCreator(mode = JsonCreator.Mode.DELEGATING)
        @JvmStatic
        fun fromWire(value: String?): SovereigntyMode? {
            if (value.isNullOrBlank()) return null
            return entries.find { it.wireValue().equals(value, ignoreCase = true) }
                ?: entries.find { it.name.equals(value, ignoreCase = true) }
        }
    }
}
