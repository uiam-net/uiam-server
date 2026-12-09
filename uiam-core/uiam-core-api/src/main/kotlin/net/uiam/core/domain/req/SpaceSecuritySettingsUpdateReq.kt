package net.uiam.core.domain.req

import jakarta.validation.Valid
import net.uiam.core.domain.resp.LoginRiskPolicyConfig
import net.uiam.core.domain.resp.SessionPolicyConfig

/**
 * 更新空间安全设置请求
 *
 * @description
 * 更新空间级别的安全策略配置。
 * 密码策略通过专门的字段存储在 tenant_spaces 表中，不在此接口更新。
 *
 * @note
 * - 只能更新租户允许覆盖的策略（受 TenantSettings.overridePolicy 约束）
 * - 如果 tenant.overridePolicy.allowSpaceOverrideLoginRiskPolicy = false，则拒绝更新
 * - 如果 tenant.overridePolicy.allowSpaceOverrideSessionPolicy = false，则拒绝更新
 *
 * @since 2026-03-22
 */
data class SpaceSecuritySettingsUpdateReq(
    // 登录风控策略（可选）
    @field:Valid
    val loginRiskPolicy: LoginRiskPolicyConfig? = null,

    // 会话策略（可选）
    @field:Valid
    val sessionPolicy: SessionPolicyConfig? = null
)
