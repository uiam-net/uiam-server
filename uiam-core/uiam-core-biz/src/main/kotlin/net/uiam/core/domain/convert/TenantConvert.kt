package net.uiam.core.domain.convert

import net.uiam.core.domain.entity.TenantEntity
import net.uiam.core.domain.resp.TenantResp

/**
 * 租户 Entity 到 Resp 的转换函数
 *
 * @author UIAM Team
 * @since 2026-02-22
 */

/**
 * 将 TenantEntity 转换为 TenantResp
 */
fun TenantEntity.toTenantResp(): TenantResp {
    return TenantResp(
        id = uuid,
        internalId = id,
        code = code,
        name = name,
        type = type,
        status = status,
        expireTime = expireTime?.toLocalDateTime(),
        contactName = null,
        contactPhone = null,
        contactEmail = null,
        createdAt = createdAt?.toLocalDateTime(),
        quotaUsers = quotaUsers,
        quotaSpaces = quotaSpaces
    )
}
