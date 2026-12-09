package net.uiam.core.service.impl.space

import org.springframework.stereotype.Service
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.resp.LoginRiskPolicyConfig
import net.uiam.core.domain.resp.OverridePolicyConfig
import net.uiam.core.domain.resp.PasswordPolicyConfig
import net.uiam.core.domain.resp.SessionPolicyConfig
import net.uiam.core.domain.resp.EffectivePolicySummary
import net.uiam.core.domain.resp.PolicySource
import net.uiam.core.domain.resp.TenantBaseline
import net.uiam.core.domain.req.SpaceSecuritySettingsUpdateReq
import net.uiam.core.domain.resp.SpaceSecuritySettingsResp
import net.uiam.core.service.space.ISpaceSecuritySettingsService

/**
 * 空间安全设置服务实现（临时存根实现）
 *
 * TODO: 完整实现需要集成租户配置、密码策略、登录风控等功能
 *
 * @author UIAM Team
 */
@Service
class SpaceSecuritySettingsServiceImpl : ISpaceSecuritySettingsService {

    override fun getSpaceSecuritySettings(spaceId: Long): SpaceSecuritySettingsResp? {
        // 临时返回默认设置
        val passwordPolicy = PasswordPolicyConfig()
        val loginRiskPolicy = LoginRiskPolicyConfig()
        val sessionPolicy = SessionPolicyConfig()
        val overridePolicy = OverridePolicyConfig()

        val tenantBaseline = TenantBaseline(
            passwordPolicy = passwordPolicy,
            loginRiskPolicy = loginRiskPolicy,
            sessionPolicy = sessionPolicy,
            overridePolicy = overridePolicy
        )

        val effectivePolicySummary = EffectivePolicySummary(
            passwordPolicySource = PolicySource.SYSTEM,
            loginRiskPolicySource = PolicySource.SYSTEM,
            sessionPolicySource = PolicySource.SYSTEM
        )

        return SpaceSecuritySettingsResp(
            id = spaceId.toString(),
            spaceId = spaceId.toString(),
            spaceName = "Default Space",
            spaceCode = "default",
            passwordPolicy = passwordPolicy,
            loginRiskPolicy = loginRiskPolicy,
            sessionPolicy = sessionPolicy,
            effectivePolicySummary = effectivePolicySummary,
            spacePolicy = null,
            tenantBaseline = tenantBaseline,
            overridePolicy = overridePolicy
        )
    }

    override fun getCurrentSpaceSecuritySettings(): SpaceSecuritySettingsResp {
        val spaceId = RequestContext.getSpaceId()
            ?: throw NoSuchElementException("No space found in current context")

        return getSpaceSecuritySettings(spaceId)
            ?: throw NoSuchElementException("Space not found: $spaceId")
    }

    override fun updateSpaceSecuritySettings(spaceId: Long, request: SpaceSecuritySettingsUpdateReq): SpaceSecuritySettingsResp {
        // 临时直接返回默认设置（不保存）
        return getSpaceSecuritySettings(spaceId)!!
    }

    override fun updateCurrentSpaceSecuritySettings(request: SpaceSecuritySettingsUpdateReq): SpaceSecuritySettingsResp {
        return getCurrentSpaceSecuritySettings()
    }

    override fun resetSpacePolicy(spaceId: Long, policyType: String): SpaceSecuritySettingsResp {
        // 临时直接返回默认设置
        return getSpaceSecuritySettings(spaceId)!!
    }

    override fun resetCurrentSpacePolicy(policyType: String): SpaceSecuritySettingsResp {
        return getCurrentSpaceSecuritySettings()
    }
}
