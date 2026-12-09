package net.uiam.authz.service

import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.springframework.cache.Cache
import org.springframework.cache.CacheManager

/**
 * 权限缓存集中失效单测（纯 Mockito）。
 *
 * 覆盖 integration-scenarios/056 的关键契约：
 * - 按用户失效覆盖 user:roles / user:dataScope / user:permissions 三组 key 级 evict；
 * - permission:check 因复合 key 只能整区清空；
 * - 全量失效覆盖全部四组缓存。
 */
class PermissionCacheManagementServiceTest {

    private val cacheManager: CacheManager = mock(CacheManager::class.java)
    private val userRolesCache: Cache = mock(Cache::class.java)
    private val dataScopeCache: Cache = mock(Cache::class.java)
    private val userPermissionsCache: Cache = mock(Cache::class.java)
    private val permissionCheckCache: Cache = mock(Cache::class.java)

    private val service = PermissionCacheManagementService(cacheManager)

    private fun stubCaches() {
        org.mockito.Mockito.`when`(cacheManager.getCache("user:roles")).thenReturn(userRolesCache)
        org.mockito.Mockito.`when`(cacheManager.getCache("user:dataScope")).thenReturn(dataScopeCache)
        org.mockito.Mockito.`when`(cacheManager.getCache("user:permissions")).thenReturn(userPermissionsCache)
        org.mockito.Mockito.`when`(cacheManager.getCache("permission:check")).thenReturn(permissionCheckCache)
    }

    @Test
    fun `evictUsers evicts per-user keys for role caches and clears permission check region`() {
        stubCaches()

        service.evictUsers(listOf(501L, 502L))

        verify(userRolesCache).evict(501L)
        verify(userRolesCache).evict(502L)
        verify(dataScopeCache).evict(501L)
        verify(dataScopeCache).evict(502L)
        verify(userPermissionsCache).evict(501L)
        verify(userPermissionsCache).evict(502L)
        // permission:check 的 key 是 "userId:code" 复合格式，无法按前缀 evict → 整区清空
        verify(permissionCheckCache).clear()
    }

    @Test
    fun `evictUsers with empty list is a no-op`() {
        stubCaches()

        service.evictUsers(emptyList())

        verify(userRolesCache, never()).evict(501L)
        verify(permissionCheckCache, never()).clear()
    }

    @Test
    fun `evictAll clears all four caches`() {
        stubCaches()

        service.evictAll()

        verify(userRolesCache).clear()
        verify(dataScopeCache).clear()
        verify(userPermissionsCache).clear()
        verify(permissionCheckCache).clear()
    }

    @Test
    fun `cache failure does not propagate`() {
        org.mockito.Mockito.`when`(cacheManager.getCache("user:roles"))
            .thenThrow(IllegalStateException("redis down"))

        // 失效失败不应打断业务变更（缓存按 TTL 自然过期兜底）
        service.evictUser(501L)
        service.evictAll()
        assertTrue(true)
    }
}
