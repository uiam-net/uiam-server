package net.uiam.authn.service

import net.uiam.authn.support.UserCurrentContext

/**
 * 应用可见性计算服务（spec 3.3 命脉算法）。
 *
 * 计算当前用户在 `tenantId + spaceId` 上下文下可见的所有应用 id 集合。
 * 算法：白名单默认 + ALLOW/DENY 策略匹配 + DENY 优先 + 空间叠加（当前空间 + 租户全局）。
 */
interface AppVisibilityService {

    /**
     * 计算当前用户在当前 tenant+space 下可见的所有应用 id。
     *
     * @param ctx 当前用户上下文（membershipId / identityId / tenantId / spaceId）
     * @return 可见应用 id 集合（已扣除 DENY）；无任何匹配策略时返回空集（白名单默认）
     */
    fun listVisibleAppIds(ctx: UserCurrentContext): Set<Long>
}
