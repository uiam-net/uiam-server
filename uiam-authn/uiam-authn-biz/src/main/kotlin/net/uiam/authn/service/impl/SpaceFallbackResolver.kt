package net.uiam.authn.service.impl

import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.resp.SpaceResp
import net.uiam.core.exception.throwError
import net.uiam.core.service.user.ISpaceService

private const val FALLBACK_DEFAULT_SPACE_CODE = "default"
private const val FALLBACK_PORTAL_SPACE_CODE = "portal"
private const val SPACE_STATUS_ACTIVE = "ACTIVE"

/**
 * 自助注册与密码重置共用空间解析回退链（Task 4，P1）：
 * 显式 [preferredSpaceCode] → `"default"` → `"portal"` → 租户首个活跃空间。
 */
internal fun resolveTenantSpaceWithFallback(
    spaceService: ISpaceService,
    tenantInternalId: Long,
    preferredSpaceCode: String?,
): SpaceResp {
    val candidates = buildList {
        preferredSpaceCode?.trim()?.takeIf { it.isNotEmpty() }?.let { add(it) }
        add(FALLBACK_DEFAULT_SPACE_CODE)
        add(FALLBACK_PORTAL_SPACE_CODE)
    }.distinct()

    for (code in candidates) {
        val found = spaceService.getByCode(tenantInternalId, code)
        if (found != null && found.status == 1 && found.internalId != null) {
            return found
        }
    }

    return spaceService.listByStatus(tenantInternalId, SPACE_STATUS_ACTIVE)
        .firstOrNull { it.status == 1 && it.internalId != null }
        ?: throwError(ErrorCodeEnum.SPACE_NOT_FOUND, "默认空间不存在，请联系管理员")
}
