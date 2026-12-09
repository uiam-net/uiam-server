package net.uiam.authz.service

import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.ArgumentMatchers
import org.mockito.Mockito
import org.springframework.cache.concurrent.ConcurrentMapCacheManager
import net.uiam.authz.domain.entity.PermissionEntity
import net.uiam.authz.domain.entity.RoleEntity
import net.uiam.authz.repository.RoleRepository
import net.uiam.authz.repository.SubjectRoleRepository

/**
 * RBAC1 继承在权限判定路径的展开测试：持有角色的祖先权限/scope 计入判定。
 */
class PermissionCheckHierarchyTest {

    private val roleRepository: RoleRepository = Mockito.mock(RoleRepository::class.java)
    private val subjectRoleRepository: SubjectRoleRepository = Mockito.mock(SubjectRoleRepository::class.java)

    private val service = PermissionCheckService(
        roleRepository, subjectRoleRepository, ConcurrentMapCacheManager()
    )

    private fun role(id: Long, parent: Long? = null, scope: String? = null) =
        RoleEntity(id = id, code = "r$id", parentRoleId = parent, allPermissionsScope = scope)

    private fun permission(code: String) = PermissionEntity(code = code)

    @Test
    fun `inherited ancestor permissions count in hasPermission`() {
        // 持有 child(10)；ancestor(1) 挂了 perm:doc:read
        Mockito.`when`(subjectRoleRepository.findRoleIdsByUser(100L)).thenReturn(listOf(10L))
        Mockito.`when`(roleRepository.findRolesByIdsForBinding(listOf(10L))).thenReturn(listOf(role(10, parent = 1)))
        Mockito.`when`(roleRepository.findRolesWithAncestors(ArgumentMatchers.anyList())).thenAnswer { invocation ->
            @Suppress("UNCHECKED_CAST")
            val roles = invocation.getArgument<List<RoleEntity>>(0)
            roles + listOf(role(1))
        }
        Mockito.`when`(roleRepository.findPermissionsByRoleIds(listOf(10L, 1L)))
            .thenReturn(listOf(permission("doc:read")))

        assertTrue(service.hasPermission(100L, "doc:read"), "祖先权限应可继承命中")
    }

    @Test
    fun `permission of held role only still works`() {
        Mockito.`when`(subjectRoleRepository.findRoleIdsByUser(100L)).thenReturn(listOf(10L))
        Mockito.`when`(roleRepository.findRolesByIdsForBinding(listOf(10L))).thenReturn(listOf(role(10)))
        Mockito.`when`(roleRepository.findRolesWithAncestors(ArgumentMatchers.anyList())).thenAnswer { invocation ->
            @Suppress("UNCHECKED_CAST")
            invocation.getArgument<List<RoleEntity>>(0)
        }
        Mockito.`when`(roleRepository.findPermissionsByRoleIds(listOf(10L))).thenReturn(listOf(permission("doc:read")))

        assertTrue(service.hasPermission(100L, "doc:read"))
        assertFalse(service.hasPermission(100L, "doc:write"))
    }

    @Test
    fun `inherited ancestor scope bypasses permission lookup`() {
        // 祖先带 system scope → 绕过
        Mockito.`when`(subjectRoleRepository.findRoleIdsByUser(100L)).thenReturn(listOf(10L))
        Mockito.`when`(roleRepository.findRolesByIdsForBinding(listOf(10L))).thenReturn(listOf(role(10, parent = 1)))
        Mockito.`when`(roleRepository.findRolesWithAncestors(ArgumentMatchers.anyList())).thenAnswer { invocation ->
            @Suppress("UNCHECKED_CAST")
            val roles = invocation.getArgument<List<RoleEntity>>(0)
            roles + listOf(role(1, scope = "system"))
        }

        assertTrue(service.hasPermission(100L, "anything:at:all"), "祖先 system scope 应继承绕过")
        Mockito.verify(roleRepository, Mockito.never())
            .findPermissionsByRoleIds(ArgumentMatchers.anyList())
    }

    @Test
    fun `getUserPermissions includes ancestor permission codes`() {
        Mockito.`when`(subjectRoleRepository.findRoleIdsByUser(100L)).thenReturn(listOf(10L))
        Mockito.`when`(roleRepository.findRolesByIdsForBinding(listOf(10L))).thenReturn(listOf(role(10, parent = 1)))
        Mockito.`when`(roleRepository.findRolesWithAncestors(ArgumentMatchers.anyList())).thenAnswer { invocation ->
            @Suppress("UNCHECKED_CAST")
            val roles = invocation.getArgument<List<RoleEntity>>(0)
            roles + listOf(role(1))
        }
        Mockito.`when`(roleRepository.findPermissionsByRoleIds(listOf(10L, 1L)))
            .thenReturn(listOf(permission("a:read"), permission("b:write")))

        assertEquals(setOf("a:read", "b:write"), service.getUserPermissions(100L))
    }
}
