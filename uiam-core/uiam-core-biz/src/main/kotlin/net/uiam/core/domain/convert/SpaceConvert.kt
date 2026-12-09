package net.uiam.core.domain.convert

import net.uiam.core.domain.entity.SpaceEntity
import net.uiam.core.domain.req.SpaceCreateReq
import net.uiam.core.domain.req.SpaceUpdateReq
import net.uiam.core.domain.resp.SpaceResp

/**
 * 空间 Entity 到 Resp 的转换扩展函数
 */
fun SpaceEntity.toSpaceResp(): SpaceResp {
    return SpaceResp(
        id = uuid ?: "",
        internalId = id,
        tenantId = null,
        internalTenantId = tenantId,
        code = code ?: "",
        name = name ?: "",
        description = description,
        status = status ?: 0,
        createdAt = createdAt?.toString() ?: "",
        updatedAt = updatedAt?.toString() ?: "",
        type = type ?: "project",
        mode = mode?.lowercase() ?: "eiam",

        // Passkey 配置
        passkeyEnabled = passkeyEnabled,
        passkeyRpId = passkeyRpId,
        passkeyRpName = passkeyRpName,
        passkeyRpOrigin = passkeyRpOrigin,
        passkeyTimeout = passkeyTimeout,
        passkeyUserVerification = passkeyUserVerification,
        passkeyAttestation = passkeyAttestation
    )
}

fun SpaceCreateReq.toSpaceEntity(): SpaceEntity {
    return SpaceEntity(
        code = code,
        name = name,
        type = "project",
        mode = mode.lowercase(),
        description = description
    )
}

fun SpaceEntity.applyUpdate(updateRequest: SpaceUpdateReq): SpaceEntity {
    return this.copy(
        name = updateRequest.name ?: name,
        description = updateRequest.description ?: description
    )
}
