package net.uiam.audit.domain.enums
import com.fasterxml.jackson.annotation.JsonCreator
import com.fasterxml.jackson.annotation.JsonValue


/**
 * 成员风险标签枚举（employee-risk-profiling P16）
 *
 * 与 metadata LABEL 体系（人工运营标签，存 membership extensions）刻意分离：
 * 本枚举是系统计算、可自动挂摘的安全标签，落 security_risk_labels 表。
 * 打标对象是行为与权限状态，不是人本身——合规红线（EU AI Act 工作场所
 * 情绪识别禁令 / 深信服离职倾向事件教训）：永不引入基于消息内容/情绪的标签。
 *
 * @author UIAM Team
 * @since 2026-09-11
 */
enum class MemberRiskLabelEnum(val code: String, val description: String) {

    NEW_IP("NEW_IP", "新 IP 登录"),
    UNFAMILIAR_DEVICE("UNFAMILIAR_DEVICE", "陌生设备登录"),
    OFF_HOURS_ACCESS("OFF_HOURS_ACCESS", "非工作时间访问"),
    MULTIPLE_FAILURES("MULTIPLE_FAILURES", "连续登录失败"),
    DEPARTING("DEPARTING", "离职监控窗口内"),
    HIGH_PRIVILEGE("HIGH_PRIVILEGE", "持有全量权限范围角色"),
    TOXIC_PERMISSIONS("TOXIC_PERMISSIONS", "危险权限组合");

    /** 出网 wire 值（REST 标准 R2 §六.5：枚举小写；@JsonValue 单一序列化出口） */
    @JsonValue
    fun wireValue(): String = code.lowercase()

    companion object {
    @JsonCreator(mode = JsonCreator.Mode.DELEGATING)
    @JvmStatic
    fun fromWire(value: String?): MemberRiskLabelEnum? {
        if (value.isNullOrBlank()) return null
        return entries.find { it.wireValue().equals(value, ignoreCase = true) }
            ?: entries.find { it.name.equals(value, ignoreCase = true) }
    }

        fun fromCode(code: String?): MemberRiskLabelEnum? =
            code?.let { c -> entries.find { it.code.equals(c, true) } }
    }
}
