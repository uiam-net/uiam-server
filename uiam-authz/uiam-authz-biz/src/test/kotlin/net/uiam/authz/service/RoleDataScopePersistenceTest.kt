package net.uiam.authz.service

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.springframework.context.ApplicationEventPublisher
import net.uiam.authz.domain.entity.RoleEntity
import net.uiam.authz.domain.enums.DataScopeEnum
import net.uiam.authz.domain.req.CreateRoleReq
import net.uiam.authz.domain.req.UpdateRoleReq
import net.uiam.authz.repository.PermissionRepository
import net.uiam.authz.repository.RoleDataPermissionRepository
import net.uiam.authz.repository.RolePermissionRepository
import net.uiam.authz.repository.RoleRepository
import net.uiam.authz.repository.SubjectRoleRepository
import net.uiam.authz.service.impl.RoleServiceImpl
import net.uiam.core.context.RequestContext
import tech.zhenbei.unilibs.rest.problem.ProblemException
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.repository.TenantRepository
import net.uiam.core.service.system.ITenantQueryService
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import java.time.Instant

/**
 * 数据范围落库与缓存失效单测（数据权限 C1/C2）。
 *
 * 验证 RoleServiceImpl 三条路径：
 * - create：dataScope 随角色落通用档（缺省 ALL；CUSTOM 必须带组织，空集 VALIDATION_ERROR）；
 * - update：三态语义——dataScope=null 保持不变（不写库不失效缓存），
 *   提供则整体替换并 evictAll 全量权限缓存；
 * - delete：数据权限配置随角色级联清理。
 */
class RoleDataScopePersistenceTest {

    private val tenantRepository: TenantRepository = mock(TenantRepository::class.java)
    private val membershipRepository: MembershipRepository = mock(MembershipRepository::class.java)
    private val permissionService: IPermissionService = mock(IPermissionService::class.java)
    private val tenantQueryService: ITenantQueryService = mock(ITenantQueryService::class.java)
    private val roleRepository: RoleRepository = mock(RoleRepository::class.java)
    private val permissionRepository: PermissionRepository = mock(PermissionRepository::class.java)
    private val subjectRoleRepository: SubjectRoleRepository = mock(SubjectRoleRepository::class.java)
    private val rolePermissionRepository: RolePermissionRepository = mock(RolePermissionRepository::class.java)
    private val roleDataPermissionRepository: RoleDataPermissionRepository = mock(RoleDataPermissionRepository::class.java)
    private val permissionCacheManagementService: PermissionCacheManagementService =
        mock(PermissionCacheManagementService::class.java)
    private val eventPublisher: ApplicationEventPublisher = mock(ApplicationEventPublisher::class.java)
    private val sodConstraintService: net.uiam.authz.engine.SodConstraintService =
        mock(net.uiam.authz.engine.SodConstraintService::class.java)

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
        eventPublisher,
        sodConstraintService
    )

    @BeforeEach
    fun setUp() {
        RequestContext.setTenantId(100L)
        RequestContext.setTenantCode("t-01")
        RequestContext.setUserId(7L)
        RequestContext.setUsername("operator")
    }

    @AfterEach
    fun tearDown() {
        RequestContext.clear()
    }

    private fun createReq(
        scope: DataScopeEnum? = DataScopeEnum.ALL,
        orgIds: List<String>? = null
    ) = CreateRoleReq(
        tenantId = 100L, code = "auditor", name = "审计员",
        type = "CUSTOM", dataScope = scope, dataScopeOrgIds = orgIds
    )


    // Mockito 5 any() 对非空 Kotlin 参数返回 null 会 NPE —— elvis 占位（同 anyRequest() 裁定）
    private fun anyRoleId(): Long = org.mockito.ArgumentMatchers.anyLong()
    private fun anyTenantId(): Long? = org.mockito.ArgumentMatchers.any()
    private fun anyScope(): DataScopeEnum = org.mockito.ArgumentMatchers.any() ?: DataScopeEnum.ALL
    private fun anyOrgs(): List<String> = org.mockito.ArgumentMatchers.any() ?: emptyList()
    private fun anyOperatorId(): Long? = org.mockito.ArgumentMatchers.any()
    private fun eqScope(value: DataScopeEnum): DataScopeEnum = org.mockito.ArgumentMatchers.eq(value) ?: value
    private fun eqOrgs(value: List<String>): List<String> = org.mockito.ArgumentMatchers.eq(value) ?: value

    private fun verifyNoScopeWrite() {
        verify(roleDataPermissionRepository, never()).replaceGenericScope(
            anyRoleId(), anyTenantId(), anyScope(), anyOrgs(), anyOperatorId()
        )
    }

    // ========== create：随角色落通用档 ==========

    @Test
    fun `create persists requested data scope as generic tier`() {
        service.create(createReq(scope = DataScopeEnum.CUSTOM, orgIds = listOf("org-a", "org-b")))

        verify(roleDataPermissionRepository).replaceGenericScope(
            roleId = anyRoleId(),
            tenantId = org.mockito.ArgumentMatchers.eq(100L),
            scope = eqScope(DataScopeEnum.CUSTOM),
            orgUuids = eqOrgs(listOf("org-a", "org-b")),
            operatorId = org.mockito.ArgumentMatchers.eq(7L)
        )
    }

    @Test
    fun `create defaults data scope to all when request omits it`() {
        service.create(createReq(scope = null))

        verify(roleDataPermissionRepository).replaceGenericScope(
            roleId = anyRoleId(),
            tenantId = org.mockito.ArgumentMatchers.eq(100L),
            scope = eqScope(DataScopeEnum.ALL),
            orgUuids = eqOrgs(emptyList()),
            operatorId = org.mockito.ArgumentMatchers.eq(7L)
        )
    }

    @Test
    fun `create rejects custom scope without orgs`() {
        assertThrows(ProblemException::class.java) {
            service.create(createReq(scope = DataScopeEnum.CUSTOM, orgIds = emptyList()))
        }
        verifyNoScopeWrite()
    }

    // ========== update：三态 + 缓存失效 ==========

    private fun existingRole() = RoleEntity(
        id = 501L, uuid = "role-uuid-501", tenantId = 100L,
        code = "auditor", name = "审计员", type = "CUSTOM"
    )

    private fun updateReq(scope: DataScopeEnum?, orgIds: List<String>? = null) = UpdateRoleReq(
        id = 501L, code = "auditor", name = "审计员",
        dataScope = scope, dataScopeOrgIds = orgIds,
        isDefault = false, description = null, sort = 0, remark = null
    )

    @Test
    fun `update replaces scope and evicts cache when data scope provided`() {
        `when`(roleRepository.findById(501L)).thenReturn(existingRole())

        service.update(updateReq(scope = DataScopeEnum.DEPT_ONLY))

        verify(roleDataPermissionRepository).replaceGenericScope(
            roleId = 501L, tenantId = 100L,
            scope = DataScopeEnum.DEPT_ONLY, orgUuids = emptyList(), operatorId = 7L
        )
        verify(permissionCacheManagementService).evictAll()
    }

    @Test
    fun `update keeps scope and cache untouched when data scope omitted`() {
        `when`(roleRepository.findById(501L)).thenReturn(existingRole())

        service.update(updateReq(scope = null))

        verifyNoScopeWrite()
        verify(permissionCacheManagementService, never()).evictAll()
    }

    @Test
    fun `update rejects custom scope without orgs`() {
        `when`(roleRepository.findById(501L)).thenReturn(existingRole())

        assertThrows(ProblemException::class.java) {
            service.update(updateReq(scope = DataScopeEnum.CUSTOM, orgIds = emptyList()))
        }
        verify(permissionCacheManagementService, never()).evictAll()
    }

    // ========== delete：级联清理 ==========

    @Test
    fun `delete cascades data permission rows`() {
        `when`(roleRepository.findById(501L)).thenReturn(existingRole())
        `when`(subjectRoleRepository.countDirectSubjectsByRole(501L)).thenReturn(0)

        val deleted = service.delete(501L)

        assertEquals(true, deleted)
        verify(roleDataPermissionRepository).deleteByRoleId(501L)
        // delete 前置校验保证零持有者/零组织挂靠，缓存无需失效
    }
}
