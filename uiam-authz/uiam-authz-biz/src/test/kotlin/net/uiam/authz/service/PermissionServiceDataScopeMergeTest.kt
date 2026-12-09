package net.uiam.authz.service

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import net.uiam.authz.domain.entity.RoleDataPermissionEntity
import net.uiam.authz.domain.entity.RoleEntity
import net.uiam.authz.domain.enums.DataScopeEnum
import net.uiam.authz.repository.PermissionRepository
import net.uiam.authz.repository.RoleDataPermissionRepository
import net.uiam.authz.repository.SubjectRoleRepository
import net.uiam.authz.service.impl.PermissionServiceImpl
import net.uiam.core.context.RequestContext
import net.uiam.core.repository.SpaceRepository
import net.uiam.core.service.system.ITenantQueryService
import net.uiam.dept.service.IOrgDataScopeResolver

/**
 * 数据范围合并单测（数据权限 C2）。
 *
 * 验证 getUserDataScope 的关键语义：
 * - 多角色合并取最宽（min level）；scope 驱动角色恒 ALL；
 * - 角色均未配置 → 按存量语义返回 ALL（dataScope=1 时代的可见面，避免存量租户静默收窄）；
 * - DEPT_ONLY/DEPT_AND_SUB 经 IOrgDataScopeResolver 解析主组织（子树展开），
 *   无主组织/展开为空时降级 SELF；
 * - CUSTOM 合并各角色组织 uuid 集（去重），空集降级 SELF。
 */
class PermissionServiceDataScopeMergeTest {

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

    private fun role(id: Long, allPermissionsScope: String? = null) = RoleEntity(
        id = id, uuid = "role-uuid-$id", tenantId = 200L,
        code = "role_$id", name = "role_$id",
        allPermissionsScope = allPermissionsScope, isBuiltin = false
    )

    private fun dataPerm(roleId: Long, scope: DataScopeEnum, orgs: String? = null) = RoleDataPermissionEntity(
        id = roleId * 10, uuid = "dp-uuid-$roleId", tenantId = 200L, roleId = roleId,
        resourceType = "*", scopeType = scope.name, scopeValue = orgs
    )

    /** 打桩：用户角色集合 + 各角色通用档配置（getUserEffectiveRoles 与 getUserDataScope 各读一次） */
    private fun stubUser(userId: Long, roles: List<RoleEntity>, perms: Map<Long, RoleDataPermissionEntity>) {
        `when`(subjectRoleRepository.selectAllEffectiveRoles(userId)).thenReturn(roles)
        `when`(roleDataPermissionRepository.findByRoleIds(roles.mapNotNull { it.id })).thenReturn(perms)
    }

    // ========== 合并规则（min level = 最宽） ==========

    @Test
    fun `mergeDataScopes returns widest scope by min level`() {
        assertEquals(DataScopeEnum.SELF, service.mergeDataScopes(emptyList()), "空集 → SELF")
        assertEquals(DataScopeEnum.ALL, service.mergeDataScopes(listOf(DataScopeEnum.SELF, DataScopeEnum.ALL)))
        assertEquals(DataScopeEnum.DEPT_ONLY, service.mergeDataScopes(listOf(DataScopeEnum.SELF, DataScopeEnum.DEPT_ONLY)))
        assertEquals(DataScopeEnum.DEPT_AND_SUB, service.mergeDataScopes(listOf(DataScopeEnum.CUSTOM, DataScopeEnum.DEPT_AND_SUB)))
        assertEquals(DataScopeEnum.SELF, service.mergeDataScopes(listOf(DataScopeEnum.SELF, DataScopeEnum.CUSTOM)), "SELF(4) 比 CUSTOM(5) 窄，min level 取 SELF")
    }

    // ========== getUserDataScope 端到端（mock 仓储） ==========

    @Test
    fun `user without roles gets self scope`() {
        stubUser(9001L, emptyList(), emptyMap())

        val scope = service.getUserDataScope(9001L)

        assertEquals(DataScopeEnum.SELF, scope.type)
        assertEquals("9001", scope.userId)
    }

    @Test
    fun `scope driven role grants all data`() {
        stubUser(
            9001L,
            listOf(role(400L, allPermissionsScope = "tenant"), role(401L)),
            mapOf(401L to dataPerm(401L, DataScopeEnum.SELF))
        )

        val scope = service.getUserDataScope(9001L)

        assertEquals(DataScopeEnum.ALL, scope.type, "scope 驱动角色（system/tenant/space）恒 ALL")
    }

    @Test
    fun `unconfigured roles keep legacy all scope`() {
        stubUser(9001L, listOf(role(401L), role(402L)), emptyMap())

        val scope = service.getUserDataScope(9001L)

        assertEquals(DataScopeEnum.ALL, scope.type, "角色均未配置数据范围 → 存量语义 ALL，不静默收窄")
    }

    @Test
    fun `multiple roles merge to widest scope`() {
        // 角色 A=SELF、角色 B=DEPT_AND_SUB → 合并取 DEPT_AND_SUB（min level）
        stubUser(
            9001L,
            listOf(role(401L), role(402L)),
            mapOf(
                401L to dataPerm(401L, DataScopeEnum.SELF),
                402L to dataPerm(402L, DataScopeEnum.DEPT_AND_SUB)
            )
        )
        `when`(orgDataScopeResolver.findPrimaryOrgUuid(9001L, null)).thenReturn("org-a")
        `when`(orgDataScopeResolver.expandSubtreeUuids("org-a")).thenReturn(setOf("org-a", "org-a-1", "org-a-2"))

        val scope = service.getUserDataScope(9001L)

        assertEquals(DataScopeEnum.DEPT_AND_SUB, scope.type)
        assertEquals(setOf("org-a", "org-a-1", "org-a-2"), scope.deptIds.toSet())
        assertEquals("org-a", scope.orgId)
    }

    @Test
    fun `dept only resolves primary org uuid`() {
        stubUser(9001L, listOf(role(401L)), mapOf(401L to dataPerm(401L, DataScopeEnum.DEPT_ONLY)))
        `when`(orgDataScopeResolver.findPrimaryOrgUuid(9001L, null)).thenReturn("org-b")

        val scope = service.getUserDataScope(9001L)

        assertEquals(DataScopeEnum.DEPT_ONLY, scope.type)
        assertEquals(listOf("org-b"), scope.deptIds)
    }

    @Test
    fun `dept scope degrades to self without primary org`() {
        stubUser(9001L, listOf(role(401L)), mapOf(401L to dataPerm(401L, DataScopeEnum.DEPT_ONLY)))
        `when`(orgDataScopeResolver.findPrimaryOrgUuid(9001L, null)).thenReturn(null)

        val scope = service.getUserDataScope(9001L)

        assertEquals(DataScopeEnum.SELF, scope.type, "无主组织 → 降级 SELF")
    }

    @Test
    fun `dept and sub degrades to self when subtree expands empty`() {
        stubUser(9001L, listOf(role(401L)), mapOf(401L to dataPerm(401L, DataScopeEnum.DEPT_AND_SUB)))
        `when`(orgDataScopeResolver.findPrimaryOrgUuid(9001L, null)).thenReturn("org-a")
        `when`(orgDataScopeResolver.expandSubtreeUuids("org-a")).thenReturn(emptySet())

        val scope = service.getUserDataScope(9001L)

        assertEquals(DataScopeEnum.SELF, scope.type, "子树展开为空 → 降级 SELF")
    }

    @Test
    fun `custom merges distinct org uuids across roles`() {
        val permA = dataPerm(401L, DataScopeEnum.CUSTOM, """["org-a"]""")
        val permB = dataPerm(402L, DataScopeEnum.CUSTOM, """["org-b","org-a"]""")
        stubUser(
            9001L,
            listOf(role(401L), role(402L)),
            mapOf(401L to permA, 402L to permB)
        )
        `when`(roleDataPermissionRepository.decodeOrgUuids(permA)).thenReturn(listOf("org-a"))
        `when`(roleDataPermissionRepository.decodeOrgUuids(permB)).thenReturn(listOf("org-b", "org-a"))

        val scope = service.getUserDataScope(9001L)

        assertEquals(DataScopeEnum.CUSTOM, scope.type)
        assertEquals(listOf("org-a", "org-b"), scope.deptIds.sorted(), "跨角色合并去重")
    }

    @Test
    fun `custom with empty org list degrades to self`() {
        // 存量脏数据：CUSTOM 行存在但 scope_value 解不出组织
        val perm = dataPerm(401L, DataScopeEnum.CUSTOM, """[]""")
        stubUser(9001L, listOf(role(401L)), mapOf(401L to perm))
        `when`(roleDataPermissionRepository.decodeOrgUuids(perm)).thenReturn(emptyList())

        val scope = service.getUserDataScope(9001L)

        assertEquals(DataScopeEnum.SELF, scope.type, "CUSTOM 空组织集 → 降级 SELF")
    }
}
