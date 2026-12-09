package net.uiam.core.domain.entity

import net.uiam.core.domain.resp.TenantResp

fun TenantEntity.toResp(): TenantResp {
    return TenantResp(
        id = uuid,
        internalId = id,
        code = code,
        name = name,
        type = type,
        status = status,
        expireTime = expireTime?.toLocalDateTime(),
        quotaUsers = quotaUsers,
        quotaSpaces = quotaSpaces,
        createdAt = createdAt?.toLocalDateTime()
    )
}
