package net.uiam.authz.engine

import org.slf4j.LoggerFactory
import org.springframework.cache.CacheManager
import org.springframework.stereotype.Component
import net.uiam.authz.domain.enums.AuthzModelTypeEnum
import net.uiam.authz.repository.SpaceAuthzModelRepository

/**
 * 空间授权模型解析器（多模型权限系统）
 *
 * 空间 → 生效模型的唯一解析点：
 * - null space（无空间上下文/租户级）回落 RBAC；
 * - 绑定值为枚举存储值（`tenant_spaces.authz_model`），非法值/查无回落 RBAC 并 warn；
 * - 解析结果按 spaceId 缓存（`authz:space-model`，显式 CacheManager 读写，行为可单测），
 *   绑定变更走 [evictWithDescendants]。
 *
 * 列为 NOT NULL DEFAULT 'rbac'，"未绑定"与"绑定 rbac"同值；本周期解析即取本行值，
 * 未来引入显式继承标记时在 [compute] 内扩展父链逻辑（spec §6）。
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
@Component
open class SpaceModelResolver(
    private val repository: SpaceAuthzModelRepository,
    private val cacheManager: CacheManager,
) {

    private val logger = LoggerFactory.getLogger(SpaceModelResolver::class.java)

    /**
     * 解析空间生效模型（null space → RBAC，不触库）
     */
    open fun resolve(spaceId: Long?): AuthzModelTypeEnum {
        if (spaceId == null) {
            return AuthzModelTypeEnum.RBAC
        }
        val cache = cacheManager.getCache(CACHE_NAME)
            ?: return compute(spaceId)
        return cache.get(spaceId, AuthzModelTypeEnum::class.java) ?: compute(spaceId).also {
            cache.put(spaceId, it)
        }
    }

    /**
     * 清除单个空间的解析缓存
     */
    fun evict(spaceId: Long) {
        cacheManager.getCache(CACHE_NAME)?.evict(spaceId)
    }

    /**
     * 清除空间及其全部后代的解析缓存（绑定变更级联生效）
     */
    fun evictWithDescendants(spaceId: Long) {
        evict(spaceId)
        repository.findDescendantIds(spaceId).forEach { evict(it) }
    }

    /** 缓存未命中的实际解析 */
    private fun compute(spaceId: Long): AuthzModelTypeEnum {
        val stored = repository.findAuthzModelBySpaceId(spaceId)
        val model = AuthzModelTypeEnum.fromCode(stored)
        if (model == null) {
            logger.warn("空间绑定值非法（stored={}），回落 RBAC: spaceId={}", stored, spaceId)
        }
        return model ?: AuthzModelTypeEnum.RBAC
    }

    companion object {
        const val CACHE_NAME = "authz:space-model"
    }
}
