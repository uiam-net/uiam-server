package net.uiam.authz.service

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import net.uiam.authz.domain.entity.PermissionEntity
import net.uiam.authz.domain.entity.RoleEntity
import net.uiam.authz.domain.entity.RolePermissionEntity
import net.uiam.authz.repository.PermissionRepository
import net.uiam.authz.repository.RoleDataPermissionRepository
import net.uiam.authz.repository.RolePermissionRepository
import net.uiam.authz.repository.RoleRepository
import net.uiam.authz.repository.SubjectRoleRepository
import net.uiam.authz.service.impl.RoleServiceImpl
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.repository.TenantRepository
import net.uiam.core.service.system.ITenantQueryService
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import java.time.Instant

/**
 * 角色权限读取契约：getPermissionsByRole 遇到「挂链指向已删除权限」时必须容忍——
 * 只返回存活权限的 uuid，不因死链让整个角色的权限列表失败（会卡死控制台的角色权限编辑）。
 *
 * 背景：权限删除是终态（无恢复路径）；现 deleteTenantPermission 级联清链 + 失效缓存，
 * 读取侧对修复前遗留的存量死链做兜底跳过 + warn。
 */
class RolePermissionsErrorContractTest {

    private val tenantRepository = mock(TenantRepository::class.java)
    private val membershipRepository = mock(MembershipRepository::class.java)
    private val permissionService = mock(IPermissionService::class.java)
    private val tenantQueryService = mock(ITenantQueryService::class.java)
    private val roleRepository = mock(RoleRepository::class.java)
    private val permissionRepository = mock(PermissionRepository::class.java)
    private val subjectRoleRepository = mock(SubjectRoleRepository::class.java)
    private val rolePermissionRepository = mock(RolePermissionRepository::class.java)
    private val roleDataPermissionRepository = mock(RoleDataPermissionRepository::class.java)
    private val permissionCacheManagementService = mock(PermissionCacheManagementService::class.java)

    private val service = RoleServiceImpl(
        tenantRepository,
        membershipRepository,
        SnowflakeIdGenerator(workerId = 1, epoch = Instant.parse("2026-01-01T00:00:00Z")),
        permissionService,
        tenantQueryService,
        roleRepository,
        permissionRepository,
        subjectRoleRepository,
        rolePermissionRepository,
        roleDataPermissionRepository,
        permissionCacheManagementService,
        org.mockito.Mockito.mock(org.springframework.context.ApplicationEventPublisher::class.java),
        org.mockito.Mockito.mock(net.uiam.authz.engine.SodConstraintService::class.java)
    )

    @Test
    fun `dangling permission links are skipped and only live uuids returned`() {
        `when`(rolePermissionRepository.listByRoleId(9L)).thenReturn(
            listOf(
                RolePermissionEntity(id = 1L, roleId = 9L, permissionId = 55L),
                RolePermissionEntity(id = 2L, roleId = 9L, permissionId = 66L)
            )
        )
        // findByIds 过滤软删行：55 已删除，66 仍存活
        `when`(permissionRepository.findByIds(listOf(55L, 66L))).thenReturn(
            listOf(PermissionEntity(id = 66L, uuid = "perm-66-uuid"))
        )

        val result = service.getPermissionsByRole(9L)

        assertEquals(listOf("perm-66-uuid"), result)
    }

    @Test
    fun `all-dangling links yield an empty permission list`() {
        `when`(rolePermissionRepository.listByRoleId(8L)).thenReturn(
            listOf(RolePermissionEntity(id = 1L, roleId = 8L, permissionId = 55L))
        )
        `when`(permissionRepository.findByIds(listOf(55L))).thenReturn(emptyList())

        assertEquals(emptyList<String>(), service.getPermissionsByRole(8L))
    }

    @Test
    fun `role permissionCount counts only links to non-deleted permissions`() {
        `when`(roleRepository.findById(9L)).thenReturn(RoleEntity(id = 9L, uuid = "role-uuid"))
        `when`(subjectRoleRepository.countByRoleId(9L)).thenReturn(1)
        `when`(rolePermissionRepository.countLiveByRoleId(9L)).thenReturn(2L)

        val resp = service.getById(9L)!!

        assertEquals(2, resp.permissionCount)
    }
}
