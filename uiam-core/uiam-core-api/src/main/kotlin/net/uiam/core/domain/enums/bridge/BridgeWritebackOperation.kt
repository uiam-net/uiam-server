package net.uiam.core.domain.enums.bridge

import com.fasterxml.jackson.annotation.JsonCreator
import com.fasterxml.jackson.annotation.JsonValue

/**
 * 回写操作类型（legacy ERP sidecar bridge）
 *
 * 与数据库 identity_source_writeback_outbox.operation 字段对应，存储小写字符串。
 *
 * - upsert:  新建/更新（幂等）
 * - disable: 停用（不物理删除，源端对象置为不可用）
 * - delete:  删除
 *
 * @author UIAM Team
 * @since 1.0.0
 */
enum class BridgeWritebackOperation(val code: String) {

    /** 新建/更新（幂等） */
    UPSERT("upsert"),

    /** 停用 */
    DISABLE("disable"),

    /** 删除 */
    DELETE("delete");

    /** 出网 wire 值（REST 标准 R2 §六.5：枚举小写；@JsonValue 单一序列化出口） */
    @JsonValue
    fun wireValue(): String = code

    companion object {

        @JsonCreator(mode = JsonCreator.Mode.DELEGATING)
        @JvmStatic
        fun fromWire(value: String?): BridgeWritebackOperation? {
            if (value.isNullOrBlank()) return null
            return entries.find { it.wireValue().equals(value, ignoreCase = true) }
                ?: entries.find { it.name.equals(value, ignoreCase = true) }
        }
    }
}
