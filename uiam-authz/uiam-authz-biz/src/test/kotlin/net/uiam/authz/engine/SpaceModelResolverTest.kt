package net.uiam.authz.engine

import kotlin.test.assertEquals
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import org.springframework.cache.concurrent.ConcurrentMapCacheManager
import net.uiam.authz.domain.enums.AuthzModelTypeEnum
import net.uiam.authz.repository.SpaceAuthzModelRepository

/**
 * 空间模型解析器测试（多模型权限系统 Task 7）
 */
class SpaceModelResolverTest {

    private val repository: SpaceAuthzModelRepository = Mockito.mock(SpaceAuthzModelRepository::class.java)
    private val cacheManager = ConcurrentMapCacheManager()
    private val resolver = SpaceModelResolver(repository, cacheManager)

    @BeforeEach
    fun reset() {
        Mockito.reset(repository)
    }

    @Test
    fun `null space falls back to rbac without repository call`() {
        assertEquals(AuthzModelTypeEnum.RBAC, resolver.resolve(null))
        Mockito.verifyNoInteractions(repository)
    }

    @Test
    fun `bound value is returned`() {
        Mockito.`when`(repository.findAuthzModelBySpaceId(9L)).thenReturn("abac")
        assertEquals(AuthzModelTypeEnum.ABAC, resolver.resolve(9L))
    }

    @Test
    fun `unknown stored value falls back to rbac`() {
        Mockito.`when`(repository.findAuthzModelBySpaceId(9L)).thenReturn("zanzibar")
        assertEquals(AuthzModelTypeEnum.RBAC, resolver.resolve(9L))
    }

    @Test
    fun `missing space row falls back to rbac`() {
        Mockito.`when`(repository.findAuthzModelBySpaceId(404L)).thenReturn(null)
        assertEquals(AuthzModelTypeEnum.RBAC, resolver.resolve(404L))
    }

    @Test
    fun `resolve result is cached until evict`() {
        Mockito.`when`(repository.findAuthzModelBySpaceId(9L)).thenReturn("abac")
        assertEquals(AuthzModelTypeEnum.ABAC, resolver.resolve(9L))
        assertEquals(AuthzModelTypeEnum.ABAC, resolver.resolve(9L))
        Mockito.verify(repository, Mockito.times(1)).findAuthzModelBySpaceId(9L)

        resolver.evictWithDescendants(9L)
        assertEquals(AuthzModelTypeEnum.ABAC, resolver.resolve(9L))
        Mockito.verify(repository, Mockito.times(2)).findAuthzModelBySpaceId(9L)
    }

    @Test
    fun `evictWithDescendants cascades to descendants`() {
        Mockito.`when`(repository.findAuthzModelBySpaceId(9L)).thenReturn("acl")
        Mockito.`when`(repository.findAuthzModelBySpaceId(10L)).thenReturn("acl")
        Mockito.`when`(repository.findAuthzModelBySpaceId(11L)).thenReturn("rbac")
        Mockito.`when`(repository.findDescendantIds(9L)).thenReturn(listOf(10L, 11L))

        resolver.resolve(9L)
        resolver.resolve(10L)
        resolver.resolve(11L)
        resolver.evictWithDescendants(9L)

        // 三个空间（自身+两个后代）的缓存都被清掉：再次 resolve 重新触库
        resolver.resolve(9L)
        resolver.resolve(10L)
        resolver.resolve(11L)
        Mockito.verify(repository, Mockito.times(1)).findDescendantIds(9L)
        Mockito.verify(repository, Mockito.times(2)).findAuthzModelBySpaceId(11L)
    }
}
