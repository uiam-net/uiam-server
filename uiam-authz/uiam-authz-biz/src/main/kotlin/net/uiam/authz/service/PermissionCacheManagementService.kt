package net.uiam.authz.service

import org.slf4j.LoggerFactory
import org.springframework.cache.CacheManager
import org.springframework.stereotype.Service

/**
 * 权限缓存集中失效服务
 *
 * 四组 Redis 缓存（CacheManager 见 core 的 CacheConfiguration）：
 * - user:roles / user:dataScope（PermissionServiceImpl）
 * - user:permissions / permission:check（PermissionCheckService）
 *
 * 规则：任何角色绑定变更（挂/摘/替换/批量加人）→ 按受影响用户 evict；
 * 角色权限聚合变更（assignPermissions）→ 影响面是角色的全部持有者，全量失效。
 *
 * CacheManager 是 transactionAware 的——在 @Transactional 变更方法内调用时，
 * evict 延迟到事务提交后执行，避免"失效后另一实例又用旧数据回填"的回填竞态。
 *
 * @author UIAM Team
 * @since 2026-09-02
 */
@Service
class PermissionCacheManagementService(
    private val cacheManager: CacheManager
) {
    private val logger = LoggerFactory.getLogger(PermissionCacheManagementService::class.java)

    companion object {
        private const val CACHE_USER_ROLES = "user:roles"
        private const val CACHE_USER_DATA_SCOPE = "user:dataScope"
        private const val CACHE_USER_PERMISSIONS = "user:permissions"
        private const val CACHE_PERMISSION_CHECK = "permission:check"
        private val ALL_CACHES = listOf(
            CACHE_USER_ROLES, CACHE_USER_DATA_SCOPE, CACHE_USER_PERMISSIONS, CACHE_PERMISSION_CHECK
        )
    }

    /**
     * 按用户失效（角色绑定变更后调用）。
     *
     * permission:check 的 key 是 "userId:permissionCode" 复合格式，Spring Cache
     * 无法按前缀 evict，只能整区清空——保守但正确。
     */
    fun evictUsers(userIds: Collection<Long>) {
        if (userIds.isEmpty()) return
        try {
            cacheManager.getCache(CACHE_USER_ROLES)?.let { c -> userIds.forEach(c::evict) }
            cacheManager.getCache(CACHE_USER_DATA_SCOPE)?.let { c -> userIds.forEach(c::evict) }
            cacheManager.getCache(CACHE_USER_PERMISSIONS)?.let { c -> userIds.forEach(c::evict) }
            cacheManager.getCache(CACHE_PERMISSION_CHECK)?.clear()
            logger.debug("权限缓存已按用户失效: users={}", userIds)
        } catch (e: Exception) {
            logger.error("权限缓存失效失败（缓存会按 TTL 自然过期）: users={}", userIds, e)
        }
    }

    /** 单用户便捷重载。 */
    fun evictUser(userId: Long) = evictUsers(listOf(userId))

    /**
     * 全量失效（角色权限聚合变更后调用——影响该角色全部持有者，逐用户枚举不经济）。
     */
    fun evictAll() {
        try {
            ALL_CACHES.forEach { name -> cacheManager.getCache(name)?.clear() }
            logger.info("权限缓存已全量失效")
        } catch (e: Exception) {
            logger.error("权限缓存全量失效失败（缓存会按 TTL 自然过期）", e)
        }
    }
}
