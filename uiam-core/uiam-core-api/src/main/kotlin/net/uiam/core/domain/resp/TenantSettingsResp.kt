package net.uiam.core.domain.resp

import net.uiam.core.domain.resp.LoginRiskPolicyConfig
import net.uiam.core.domain.resp.MfaPolicyConfig
import net.uiam.core.domain.resp.NotificationPolicyConfig
import net.uiam.core.domain.resp.OverridePolicyConfig
import net.uiam.core.domain.resp.PasswordPolicyConfig
import net.uiam.core.domain.resp.SessionPolicyConfig

/**
 * 租户设置响应
 *
 * @author UIAM Team
 * @since 2026-03-08
 */
data class TenantSettingsResp(
    val id: String,
    val tenantId: String,
    val tenantName: String,
    val logoUrl: String? = null,
    val description: String? = null,
    val maxUsers: Int,
    val maxSpaces: Int,
    val usedUsers: Int = 0,
    val usedSpaces: Int = 0,
    val passwordPolicy: PasswordPolicyConfig = PasswordPolicyConfig(),
    val loginRiskPolicy: LoginRiskPolicyConfig = LoginRiskPolicyConfig(),
    val mfaPolicy: MfaPolicyConfig = MfaPolicyConfig(),
    val sessionPolicy: SessionPolicyConfig = SessionPolicyConfig(),
    val overridePolicy: OverridePolicyConfig = OverridePolicyConfig(),
    val notificationPolicy: NotificationPolicyConfig = NotificationPolicyConfig(),
    val createdAt: String,
    val updatedAt: String,
)
