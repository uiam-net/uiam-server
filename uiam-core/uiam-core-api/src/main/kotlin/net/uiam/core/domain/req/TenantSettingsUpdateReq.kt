package net.uiam.core.domain.req

import jakarta.validation.Valid
import jakarta.validation.constraints.Max
import jakarta.validation.constraints.Min
import net.uiam.core.domain.resp.LoginRiskPolicyConfig
import net.uiam.core.domain.resp.MfaPolicyConfig
import net.uiam.core.domain.resp.NotificationPolicyConfig
import net.uiam.core.domain.resp.OverridePolicyConfig
import net.uiam.core.domain.resp.PasswordPolicyConfig
import net.uiam.core.domain.resp.SessionPolicyConfig

/**
 * 更新租户设置请求
 *
 * @author UIAM Team
 * @since 2026-03-08
 */
data class TenantSettingsUpdateReq(
    val logoUrl: String? = null,
    val description: String? = null,

    @field:Min(value = 1, message = "最大用户数必须大于0")
    @field:Max(value = 10000, message = "最大用户数不能超过10000")
    val maxUsers: Int? = null,

    @field:Min(value = 1, message = "最大空间数必须大于0")
    @field:Max(value = 100, message = "最大空间数不能超过100")
    val maxSpaces: Int? = null,

    @field:Valid
    val passwordPolicy: PasswordPolicyConfig? = null,

    @field:Valid
    val loginRiskPolicy: LoginRiskPolicyConfig? = null,

    @field:Valid
    val mfaPolicy: MfaPolicyConfig? = null,

    @field:Valid
    val sessionPolicy: SessionPolicyConfig? = null,

    @field:Valid
    val overridePolicy: OverridePolicyConfig? = null,

    @field:Valid
    val notificationPolicy: NotificationPolicyConfig? = null,
)
