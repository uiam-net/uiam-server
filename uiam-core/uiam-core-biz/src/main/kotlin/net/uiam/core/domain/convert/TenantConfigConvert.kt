package net.uiam.core.domain.convert

import net.uiam.core.domain.entity.TenantConfigEntity
import net.uiam.core.domain.resp.TenantConfigResp

/**
 * 租户配置 Entity 到 Resp 的转换函数
 *
 * @author UIAM Team
 * @since 2026-02-22
 */

/**
 * 将 TenantConfigEntity 转换为 TenantConfigResp
 */
fun TenantConfigEntity.toTenantConfigResp(): TenantConfigResp {
    return TenantConfigResp(
        id = uuid,
        internalId = id,
        tenantId = null,
        internalTenantId = tenantId,
        key = configKey,
        value = configValue,
        dataType = dataType,
        description = description,
        isPublic = isPublic,
        configGroup = configGroup,
        createdAt = createdAt?.toLocalDateTime(),
        updatedAt = updatedAt?.toLocalDateTime()
    )
}
