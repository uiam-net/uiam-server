package net.uiam.core.service.impl.tenant

import org.springframework.stereotype.Service
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.TenantConfigEntity
import net.uiam.core.domain.req.TenantSettingsUpdateReq
import net.uiam.core.domain.resp.TenantSettingsResp
import net.uiam.core.service.system.ITenantConfigService
import net.uiam.core.service.tenant.ITenantSettingsService
import java.time.OffsetDateTime

/**
 * 租户设置服务实现（临时存根实现）
 *
 * TODO: 完整实现需要集成租户配置、配额管理、安全策略等功能
 *
 * @author UIAM Team
 */
@Service
class TenantSettingsServiceImpl(
    private val tenantConfigService: ITenantConfigService
) : ITenantSettingsService {

    override fun getCurrentTenantSettings(): TenantSettingsResp {
        // 临时返回默认设置
        val tenantId = RequestContext.getTenantId()
            ?: throw NoSuchElementException("No tenant found in current context")

        return getTenantSettings(tenantId)
            ?: throw NoSuchElementException("Tenant settings not found: $tenantId")
    }

    override fun updateCurrentTenantSettings(request: TenantSettingsUpdateReq): TenantSettingsResp {
        // 临时直接返回默认设置（不保存）
        return getCurrentTenantSettings()
    }

    override fun getTenantSettings(tenantId: Long): TenantSettingsResp? {
        // 临时返回默认设置
        // 实际实现需要从数据库查询租户配置
        val now = OffsetDateTime.now()
        return TenantSettingsResp(
            id = tenantId.toString(),
            tenantId = tenantId.toString(),
            tenantName = "Default Tenant",
            logoUrl = null,
            description = null,
            maxUsers = 100,
            maxSpaces = 10,
            usedUsers = 0,
            usedSpaces = 0,
            passwordPolicy = net.uiam.core.domain.resp.PasswordPolicyConfig(),
            loginRiskPolicy = net.uiam.core.domain.resp.LoginRiskPolicyConfig(),
            mfaPolicy = net.uiam.core.domain.resp.MfaPolicyConfig(),
            sessionPolicy = net.uiam.core.domain.resp.SessionPolicyConfig(),
            overridePolicy = net.uiam.core.domain.resp.OverridePolicyConfig(),
            notificationPolicy = net.uiam.core.domain.resp.NotificationPolicyConfig(),
            createdAt = now.toString(),
            updatedAt = now.toString()
        )
    }

    override fun initTenantSettings(tenantId: Long, maxUsers: Int, maxSpaces: Int) {
        // 初始化租户配额配置
        tenantConfigService.set(
            tenantId = tenantId,
            key = "quota.max_users",
            value = maxUsers,
            dataType = TenantConfigEntity.TYPE_NUMBER,
            operatorId = null
        )

        tenantConfigService.set(
            tenantId = tenantId,
            key = "quota.max_spaces",
            value = maxSpaces,
            dataType = TenantConfigEntity.TYPE_NUMBER,
            operatorId = null
        )

        // 初始化租户设置创建时间
        tenantConfigService.set(
            tenantId = tenantId,
            key = "settings.created_at",
            value = OffsetDateTime.now().toString(),
            dataType = TenantConfigEntity.TYPE_STRING,
            operatorId = null
        )

        // 标记租户设置已初始化
        tenantConfigService.set(
            tenantId = tenantId,
            key = "settings.initialized",
            value = "true",
            dataType = TenantConfigEntity.TYPE_BOOLEAN,
            operatorId = null
        )
    }
}
