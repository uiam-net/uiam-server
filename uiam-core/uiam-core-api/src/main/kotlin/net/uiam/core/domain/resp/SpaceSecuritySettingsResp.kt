package net.uiam.core.domain.resp

import com.fasterxml.jackson.annotation.JsonCreator
import com.fasterxml.jackson.annotation.JsonValue
import net.uiam.core.domain.resp.LoginRiskPolicyConfig
import net.uiam.core.domain.resp.OverridePolicyConfig
import net.uiam.core.domain.resp.PasswordPolicyConfig
import net.uiam.core.domain.resp.SessionPolicyConfig

/**
 * 空间自有策略配置（可选）
 *
 * @description
 * 如果空间未覆盖某项策略，对应字段为 null
 *
 * @since 2026-03-22
 */
data class SpaceOwnPolicy(
    val passwordPolicy: PasswordPolicyConfig? = null,
    val loginRiskPolicy: LoginRiskPolicyConfig? = null,
    val sessionPolicy: SessionPolicyConfig? = null
)

/**
 * 租户基线配置
 *
 * @description
 * 租户级别的默认安全策略配置，空间可以继承或覆盖
 *
 * @since 2026-03-22
 */
data class TenantBaseline(
    val passwordPolicy: PasswordPolicyConfig,
    val loginRiskPolicy: LoginRiskPolicyConfig,
    val sessionPolicy: SessionPolicyConfig,
    val overridePolicy: OverridePolicyConfig
)

/**
 * 空间安全设置响应
 *
 * @description
 * 当前空间的实际生效安全配置，包括：
 * - 密码策略（从 tenant_spaces 表读取）
 * - 登录风控策略（空间覆盖或租户基线）
 * - 会话策略（空间覆盖或租户基线）
 * - 覆盖策略（显示哪些策略覆盖了租户基线）
 * - 生效策略摘要
 * - 空间自有配置（如果未覆盖则为 null）
 * - 租户基线配置（用于参考和恢复默认）
 *
 * @note
 * - 如果空间未覆盖某项策略，则继承租户基线
 * - effectivePolicySummary 用于前端显示"继承/覆盖"状态
 * - spacePolicy 用于前端判断空间是否已覆盖
 * - tenantBaseline 用于前端显示对比和恢复默认
 *
 * @since 2026-03-22
 */
data class SpaceSecuritySettingsResp(
    val id: String,
    val spaceId: String,
    val spaceName: String,
    val spaceCode: String,

    // 实际生效的策略（聚合后，用于显示）
    val passwordPolicy: PasswordPolicyConfig,
    val loginRiskPolicy: LoginRiskPolicyConfig,
    val sessionPolicy: SessionPolicyConfig,

    // 策略来源信息
    val effectivePolicySummary: EffectivePolicySummary,

    // 空间自有配置（如果未覆盖则为 null）
    val spacePolicy: SpaceOwnPolicy? = null,

    // 租户基线配置（用于参考和恢复默认）
    val tenantBaseline: TenantBaseline,

    // 租户是否允许覆盖（冗余字段，方便前端访问）
    val overridePolicy: OverridePolicyConfig
)

/**
 * 生效策略摘要
 *
 * @description
 * 显示每项策略的生效来源：
 * - space: 空间覆盖
 * - tenant: 继承租户基线
 * - system: 使用系统默认值
 */
data class EffectivePolicySummary(
    val passwordPolicySource: PolicySource,
    val loginRiskPolicySource: PolicySource,
    val sessionPolicySource: PolicySource
)

/**
 * 策略来源枚举
 */
enum class PolicySource {
    /**
     * 空间覆盖
     */
    SPACE,

    /**
     * 继承租户基线
     */
    TENANT,

    /**
     * 使用系统默认值
     */
    SYSTEM;

    /** 出网 wire 值（REST 标准 R2 §六.5：枚举小写；@JsonValue 单一序列化出口） */
    @JsonValue
    fun wireValue(): String = name.lowercase()

    companion object {
        @JsonCreator(mode = JsonCreator.Mode.DELEGATING)
        @JvmStatic
        fun fromWire(value: String?): PolicySource? {
            if (value.isNullOrBlank()) return null
            return entries.find { it.wireValue().equals(value, ignoreCase = true) }
                ?: entries.find { it.name.equals(value, ignoreCase = true) }
        }
    }
}
