package net.uiam.authz.service

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import net.uiam.authz.domain.entity.PermissionEntity
import net.uiam.authz.domain.entity.RoleEntity
import net.uiam.authz.repository.PermissionRepository
import net.uiam.authz.repository.RoleDataPermissionRepository
import net.uiam.dept.service.IOrgDataScopeResolver
import net.uiam.authz.repository.SubjectRoleRepository
import net.uiam.authz.service.impl.PermissionServiceImpl
import net.uiam.core.context.RequestContext
import net.uiam.core.repository.SpaceRepository
import net.uiam.core.service.system.ITenantQueryService

/**
 * scope 驱动权限展开的租户边界单测（运行时锚定 2026-09-08 实锉泄漏）。
 *
 * tenant_admin 通配（all_permissions_scope=tenant）经 findAllActive 全局目录展开，
 * 必须收口在 tenant_id=0 平台基线 + 当前租户内；其他租户的自定义权限不得出现。
 * 语义对齐 getPermissionTree 的既有边界（全局基线 + 本租户自定义）。
 */
class PermissionServiceScopeBoundaryTest {

    private val subjectRoleRepository: SubjectRoleRepository = mock(SubjectRoleRepository::class.java)
    private val permissionRepository: PermissionRepository = mock(PermissionRepository::class.java)
    private val tenantQueryService: ITenantQueryService = mock(ITenantQueryService::class.java)
    private val spaceRepository: SpaceRepository = mock(SpaceRepository::class.java)
    private val roleDataPermissionRepository: RoleDataPermissionRepository = mock(RoleDataPermissionRepository::class.java)
    private val orgDataScopeResolver: IOrgDataScopeResolver = mock(IOrgDataScopeResolver::class.java)

    private val service = PermissionServiceImpl(
        subjectRoleRepository, permissionRepository, tenantQueryService, spaceRepository,
        roleDataPermissionRepository, orgDataScopeResolver
    )

    @AfterEach
    fun resetContext() {
        RequestContext.clear()
    }

    private fun perm(id: Long, tenantId: Long?, code: String, category: String) = PermissionEntity(
        id = id, uuid = "perm-uuid-$id", tenantId = tenantId,
        code = code, name = code, category = category
    )

    private fun scopeRole(scope: String) = RoleEntity(
        id = 400L, uuid = "role-uuid-400", tenantId = 200L, code = "${scope}_admin",
        name = scope, allPermissionsScope = scope, isBuiltin = true
    )

    @Test
    fun `tenant scope expansion excludes other tenants custom permissions`() {
        RequestContext.setTenantId(200L)
        `when`(subjectRoleRepository.selectAllEffectiveRoles(9001L)).thenReturn(listOf(scopeRole("tenant")))
        `when`(permissionRepository.findAllActive()).thenReturn(
            listOf(
                perm(1L, 0L, "tenant:user:create", "tenant"),
                perm(2L, 200L, "acme:crm:list", "custom"),
                perm(3L, 300L, "acme:order:view", "custom")
            )
        )

        val codes = service.getUserPermissions(9001L).mapNotNull { it.code }.toSet()

        assertTrue("tenant:user:create" in codes, "平台基线种子应保留")
        assertTrue("acme:crm:list" in codes, "本租户自定义应保留")
        assertFalse("acme:order:view" in codes, "他租户自定义权限不得出现在展开结果中")
    }

    @Test
    fun `tenant scope expansion excludes system category permissions`() {
        RequestContext.setTenantId(200L)
        `when`(subjectRoleRepository.selectAllEffectiveRoles(9001L)).thenReturn(listOf(scopeRole("tenant")))
        `when`(permissionRepository.findAllActive()).thenReturn(
            listOf(
                perm(1L, 0L, "tenant:create", "system"),
                perm(2L, 0L, "tenant:user:create", "tenant")
            )
        )

        val codes = service.getUserPermissions(9001L).mapNotNull { it.code }.toSet()

        assertFalse("tenant:create" in codes, "system category 是平台管理权限，不入租户展开")
        assertTrue("tenant:user:create" in codes)
    }

    @Test
    fun `space scope expansion respects tenant boundary too`() {
        RequestContext.setTenantId(200L)
        `when`(subjectRoleRepository.selectAllEffectiveRoles(9001L)).thenReturn(listOf(scopeRole("space")))
        `when`(permissionRepository.findAllActive()).thenReturn(
            listOf(
                perm(1L, 0L, "space:connector:create", "space"),
                perm(2L, 200L, "acme:portal:browse", "space"),
                perm(3L, 300L, "other:portal:browse", "space")
            )
        )

        val codes = service.getUserPermissions(9001L).mapNotNull { it.code }.toSet()

        assertTrue("space:connector:create" in codes)
        assertTrue("acme:portal:browse" in codes)
        assertFalse("other:portal:browse" in codes, "space scope 同样不得泄漏他租户权限")
    }

    @Test
    fun `missing tenant context falls back to platform baseline only`() {
        `when`(subjectRoleRepository.selectAllEffectiveRoles(9001L)).thenReturn(listOf(scopeRole("tenant")))
        `when`(permissionRepository.findAllActive()).thenReturn(
            listOf(
                perm(1L, 0L, "tenant:user:create", "tenant"),
                perm(2L, 200L, "acme:crm:list", "custom"),
                perm(3L, 300L, "acme:order:view", "custom")
            )
        )

        val codes = service.getUserPermissions(9001L).mapNotNull { it.code }.toSet()

        assertTrue("tenant:user:create" in codes)
        assertFalse("acme:crm:list" in codes, "无租户上下文时不展开任何租户自定义权限")
        assertFalse("acme:order:view" in codes)
    }
}
