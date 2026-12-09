package net.uiam.authz.service.impl

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.api.Assertions.assertNotNull
import org.mockito.ArgumentMatchers.anyLong
import org.mockito.Mockito.any
import org.mockito.Mockito.doAnswer
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.springframework.beans.factory.ObjectProvider
import org.springframework.context.ApplicationEventPublisher
import net.uiam.authz.domain.entity.RoleEntity
import net.uiam.authz.repository.PermissionRepository
import net.uiam.authz.repository.RoleDataPermissionRepository
import net.uiam.authz.repository.RolePermissionRepository
import net.uiam.authz.repository.RoleRepository
import net.uiam.authz.repository.SubjectRoleRepository
import net.uiam.authz.service.IPermissionService
import net.uiam.authz.service.PermissionCacheManagementService
import net.uiam.core.bridge.IBridgeWritebackHook
import net.uiam.core.bridge.ISourceManagedGuard
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.TenantEntity
import net.uiam.core.domain.enums.bridge.BridgeEntityType
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.repository.TenantRepository
import net.uiam.core.service.system.ITenantQueryService
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.rest.problem.ProblemException
import java.time.Instant

/**
 * [RoleServiceImpl.updateStatus] 单测（legacy ERP sidecar bridge 同步管线状态同步入口）：
 *
 * - 未知 id → resource_not_found；
 * - 源端托管只读锁照常生效（assertWritable(ROLE, [id])）；
 * - 系统特殊角色 / 普通租户内置角色不可改；
 * - 幂等：状态未变不写库、不失效缓存；
 * - 真实状态变更：持久化 status + 失效权限缓存（口径同 update 的语义性变更）。
 *
 * @author UIAM Team
 */
class RoleServiceImplTest {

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
    private val sourceManagedGuard: ISourceManagedGuard = mock(ISourceManagedGuard::class.java)
    private val hook = mock(IBridgeWritebackHook::class.java)

    @Suppress("UNCHECKED_CAST")
    private val hookProvider = mock(ObjectProvider::class.java) as ObjectProvider<IBridgeWritebackHook>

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
        sodConstraintService,
        sourceManagedGuard = sourceManagedGuard,
        writebackHook = hookProvider,
    )

    @BeforeEach
    fun setUp() {
        RequestContext.setTenant(100L, "t-01")
        // toResp 路径的计数（Kotlin 非空返回：不 stub 会在 mock 默认 null 上 NPE）
        `when`(subjectRoleRepository.countByRoleId(anyLong())).thenReturn(0)
        `when`(rolePermissionRepository.countLiveByRoleId(anyLong())).thenReturn(0L)
        `when`(hookProvider.ifAvailable).thenReturn(hook)
    }

    @AfterEach
    fun tearDown() {
        RequestContext.clear()
    }

    private fun roleEntity(id: Long, code: String? = "erp_admin", status: Int = 1, isBuiltin: Boolean = false) = RoleEntity(
        id = id,
        uuid = "role-uuid-$id",
        tenantId = 100L,
        code = code,
        name = "角色$id",
        status = status,
        isBuiltin = isBuiltin,
    )

    // ================================ 正常路径 ================================

    @Test
    fun `updateStatus persists the new status and evicts the permission cache`() {
        `when`(roleRepository.findById(31L)).thenReturn(roleEntity(31L, status = 1))
        // doAnswer 列表捕获（Mockito Java matcher 对 Kotlin 非空参数返回 null 会触发空检查，同模块裁定）
        val updated = mutableListOf<RoleEntity>()
        doAnswer { invocation ->
            updated += invocation.getArgument<RoleEntity>(0)
            Unit
        }.`when`(roleRepository).update(any() ?: RoleEntity())

        val resp = service.updateStatus(31L, 0)

        verify(sourceManagedGuard).assertWritable(BridgeEntityType.ROLE, listOf(31L))
        assertEquals(0, updated.single().status)
        assertEquals(31L, updated.single().id)
        assertNotNull(updated.single().updatedAt)
        verify(permissionCacheManagementService).evictAll()
        assertEquals(0, resp.status)
    }

    @Test
    fun `updateStatus is idempotent when the status already matches`() {
        `when`(roleRepository.findById(31L)).thenReturn(roleEntity(31L, status = 1))

        val resp = service.updateStatus(31L, 1)

        verify(roleRepository, never()).update(any() ?: RoleEntity())
        verify(permissionCacheManagementService, never()).evictAll()
        assertEquals(1, resp.status)
    }

    // ================================ 失败路径 ================================

    @Test
    fun `updateStatus of an unknown id fails with resource_not_found`() {
        `when`(roleRepository.findById(99L)).thenReturn(null)

        val ex = assertThrows<ProblemException> { service.updateStatus(99L, 0) }

        assertEquals("resource_not_found", ex.code)
        verify(roleRepository, never()).update(any() ?: RoleEntity())
    }

    @Test
    fun `updateStatus rejects system special roles`() {
        `when`(roleRepository.findById(1L)).thenReturn(roleEntity(1L, code = "system_admin"))

        val ex = assertThrows<ProblemException> { service.updateStatus(1L, 0) }

        assertEquals("operation_not_allowed", ex.code)
        verify(roleRepository, never()).update(any() ?: RoleEntity())
    }

    @Test
    fun `updateStatus rejects builtin roles of a non system tenant`() {
        `when`(roleRepository.findById(5L)).thenReturn(roleEntity(5L, isBuiltin = true))
        `when`(tenantRepository.findTenantById(100L)).thenReturn(TenantEntity(id = 100L, code = "acme", name = "Acme"))

        val ex = assertThrows<ProblemException> { service.updateStatus(5L, 0) }

        assertEquals("access_denied", ex.code)
        verify(roleRepository, never()).update(any() ?: RoleEntity())
    }
}
