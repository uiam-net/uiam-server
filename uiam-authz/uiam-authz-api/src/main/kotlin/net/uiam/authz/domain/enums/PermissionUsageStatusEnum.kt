package net.uiam.authz.domain.enums
import com.fasterxml.jackson.annotation.JsonCreator
import com.fasterxml.jackson.annotation.JsonValue


/**
 * 权限使用状态（permission-usage-analysis S5）。
 *
 * 口径以观察窗口（days）为界：
 * - NEVER_USED：绑定端点从未被任何成员采样到（无使用行）；
 * - ACTIVE：最近一次使用落在窗口内（last_used_at >= since）；
 * - DORMANT：有历史使用但最近一次使用早于窗口起点。
 *
 * @author UIAM Team
 * @since 2026-09-13
 */
enum class PermissionUsageStatusEnum(val code: String, val label: String) {

    ACTIVE("ACTIVE", "窗口内活跃"),
    DORMANT("DORMANT", "休眠（有历史使用）"),
    NEVER_USED("NEVER_USED", "从未使用");

    /** 出网 wire 值（REST 标准 R2 §六.5：枚举小写；@JsonValue 单一序列化出口） */
    @JsonValue
    fun wireValue(): String = code.lowercase()

    companion object {
    @JsonCreator(mode = JsonCreator.Mode.DELEGATING)
    @JvmStatic
    fun fromWire(value: String?): PermissionUsageStatusEnum? {
        if (value.isNullOrBlank()) return null
        return entries.find { it.wireValue().equals(value, ignoreCase = true) }
            ?: entries.find { it.name.equals(value, ignoreCase = true) }
    }

        fun fromCode(code: String?): PermissionUsageStatusEnum? =
            code?.let { c -> entries.firstOrNull { it.code == c } }
    }
}
