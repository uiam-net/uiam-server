package net.uiam.authz.service

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.ArgumentMatchers.anyLong
import org.mockito.Mockito.any
import org.mockito.Mockito.doAnswer
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.springframework.context.ApplicationEventPublisher
import net.uiam.authz.domain.entity.RoleEntity
import net.uiam.authz.domain.entity.SubjectRoleEntity
import net.uiam.authz.domain.enums.RoleSourceEnum
import net.uiam.authz.domain.enums.SubjectTypeEnum
import net.uiam.authz.domain.req.UpdateRoleReq
import net.uiam.authz.repository.PermissionRepository
import net.uiam.authz.repository.RoleDataPermissionRepository
import net.uiam.authz.repository.RolePermissionRepository
import net.uiam.authz.repository.RoleRepository
import net.uiam.authz.repository.SubjectRoleRepository
import net.uiam.authz.service.impl.RoleServiceImpl
import net.uiam.core.bridge.BridgeEntityChanged
import net.uiam.core.domain.enums.bridge.BridgeEntityType
import net.uiam.core.domain.enums.bridge.BridgeWritebackOperation
import net.uiam.core.bridge.IBridgeWritebackHook
import net.uiam.core.bridge.ISourceManagedGuard
import net.uiam.core.bridge.SourceManagedGuard
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.repository.IdentitySourceBindingRepository
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.repository.TenantRepository
import net.uiam.core.service.system.ITenantQueryService
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.rest.problem.ProblemException
import org.springframework.beans.factory.ObjectProvider
import java.time.Instant
import kotlin.test.assertTrue

/**
 * 角色写路径的源端托管只读锁 + 回写事件捕获测试（legacy ERP sidecar bridge Task 3）。
 *
 * 锁口径：role 侧 update/delete/assignPermissions/removePermissions/clearPermissions；
 * assignment 行侧 removeFromUser / replaceUserRoles（托管分配既不删也不重建，只替换 native 分配）。
 * 回写口径：assignToUserWithExpiry 漏斗 → ROLE_ASSIGNMENT upsert；
 * removeFromUser 与 replaceUserRoles 删除分支 → ROLE_ASSIGNMENT delete（同三键载荷）。
 *
 * @author UIAM Team
 * @since 1.0.0
 */
class RoleServiceManagedLockTest {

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
    private val bindingRepository = mock(IdentitySourceBindingRepository::class.java)
    private val guard: ISourceManagedGuard = SourceManagedGuard(bindingRepository)
    private val hook = mock(IBridgeWritebackHook::class.java)

    @Suppress("UNCHECKED_CAST")
    private val hookProvider = mock(ObjectProvider::class.java) as ObjectProvider<IBridgeWritebackHook>

    /** 回写事件收集（doAnswer 旁路捕获，规避 Mockito any/capture 对非空 Kotlin 参数的 null 语义） */
    private val events = mutableListOf<BridgeEntityChanged>()

    /** assignToUserWithExpiry 插入的分配行收集 */
    private val insertedAssignments = mutableListOf<SubjectRoleEntity>()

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
        sourceManagedGuard = guard,
        writebackHook = hookProvider,
    )

    @BeforeEach
    fun setUp() {
        RequestContext.setTenant(100L, "t-01")
        // toResp 路径的计数（Kotlin 非空返回：不 stub 会在 mock 默认 null 上 NPE）
        `when`(subjectRoleRepository.countByRoleId(anyLong())).thenReturn(0)
        `when`(rolePermissionRepository.countLiveByRoleId(anyLong())).thenReturn(0L)
        `when`(hookProvider.ifAvailable).thenReturn(hook)
        doAnswer { invocation ->
            events.add(invocation.getArgument(0))
            Unit
        }.`when`(hook).onEntityChanged(anyEvent())
        doAnswer { invocation ->
            insertedAssignments.add(invocation.getArgument(0))
            1
        }.`when`(subjectRoleRepository).insert(anySubjectRole())
    }

    @AfterEach
    fun tearDown() {
        RequestContext.clear()
    }

    // Mockito 5 any() 对非空 Kotlin 参数返回 null 会 NPE —— elvis 占位（同 RolePrivilegeEventPublishTest 裁定）
    private fun anySubjectRole(): SubjectRoleEntity = any() ?: SubjectRoleEntity()

    private fun anyEvent(): BridgeEntityChanged = any() ?: BridgeEntityChanged(
        entityType = BridgeEntityType.ROLE_ASSIGNMENT,
        operation = BridgeWritebackOperation.UPSERT,
        tenantId = 0L,
        spaceId = null,
        internalId = 0L,
        payload = emptyMap(),
    )

    private fun roleEntity(id: Long, code: String?, tenantId: Long? = null) = RoleEntity(
        id = id,
        uuid = "role-uuid-$id",
        tenantId = tenantId,
        code = code,
        name = "角色$id"
    )

    private fun membership(id: Long, tenantId: Long, username: String, externalId: String? = null) = MembershipEntity(
        id = id,
        uuid = "m-$id",
        tenantId = tenantId,
        username = username,
        externalId = externalId,
    )

    private fun updateReq(id: Long) = UpdateRoleReq(
        id = id,
        name = "改名",
        code = null,
        parentRoleUuid = null,
        maxMembers = null,
        dataScope = null,
        dataScopeOrgIds = null,
        isDefault = null,
        description = null,
        sort = null,
        remark = null
    )

    // ========== 锁：role 侧 ==========

    @Test
    fun `update delete assignPermissions and clearPermissions of a managed role throw`() {
        `when`(roleRepository.findById(66L)).thenReturn(roleEntity(66L, "auditor"))
        `when`(bindingRepository.findManagedInternalIds(100L, BridgeEntityType.ROLE, listOf(66L)))
            .thenReturn(setOf(66L))

        val updateEx = assertThrows<ProblemException> { service.update(updateReq(66L)) }
        val deleteEx = assertThrows<ProblemException> { service.delete(66L) }
        val assignPermsEx =
            assertThrows<ProblemException> { service.assignPermissions(66L, listOf("perm-1"), createdBy = 7L) }
        val clearPermsEx = assertThrows<ProblemException> { service.clearPermissions(66L) }

        assertEquals("source_managed_readonly", updateEx.code)
        assertEquals("source_managed_readonly", deleteEx.code)
        assertEquals("source_managed_readonly", assignPermsEx.code)
        assertEquals("source_managed_readonly", clearPermsEx.code)
        verify(roleRepository, never()).update(any() ?: RoleEntity())
        verify(rolePermissionRepository, never()).deleteByRoleId(66L)
    }

    // ========== 锁：assignment 行侧 ==========

    @Test
    fun `removeFromUser of a managed assignment throws`() {
        `when`(subjectRoleRepository.findDirectAssignmentRowIds(42L, null)).thenReturn(mapOf(55L to 900L))
        `when`(bindingRepository.findManagedInternalIds(100L, BridgeEntityType.ROLE_ASSIGNMENT, listOf(900L)))
            .thenReturn(setOf(900L))

        val ex = assertThrows<ProblemException> {
            service.removeFromUser(userId = 42L, roleId = 55L, spaceId = null)
        }

        assertEquals("source_managed_readonly", ex.code)
        verify(subjectRoleRepository, never()).deleteBySubjectAndRole(
            SubjectTypeEnum.USER, 42L, 55L, RoleSourceEnum.DIRECT.name, null, null
        )
        assertTrue(events.isEmpty())
    }

    @Test
    fun `replaceUserRoles keeps managed assignments and adds the native role`() {
        `when`(subjectRoleRepository.selectDirectUserRoles(42L, null)).thenReturn(
            listOf(roleEntity(55L, "managed"), roleEntity(77L, "native-held"))
        )
        `when`(subjectRoleRepository.findDirectAssignmentRowIds(42L, null))
            .thenReturn(mapOf(55L to 900L, 77L to 901L))
        `when`(bindingRepository.findManagedInternalIds(100L, BridgeEntityType.ROLE_ASSIGNMENT, listOf(900L, 901L)))
            .thenReturn(setOf(900L))
        // resolveRoleInternalId：uuid 优先，数字串兜底
        `when`(roleRepository.findByUuid("55")).thenReturn(roleEntity(55L, "managed"))
        `when`(roleRepository.findByUuid("66")).thenReturn(roleEntity(66L, "new-native"))
        `when`(membershipRepository.findMembershipsByIds(listOf(42L)))
            .thenReturn(listOf(membership(42L, 100L, "zhangsan")))
        `when`(roleRepository.findByIdForBinding(66L)).thenReturn(roleEntity(66L, "new-native"))
        `when`(subjectRoleRepository.checkUserHasRole(42L, 66L, null)).thenReturn(0)

        service.replaceUserRoles(userId = 42L, roleIds = listOf("55", "66"), createdBy = 7L, spaceId = null)

        // 托管分配 55：既不删除也不重建
        verify(subjectRoleRepository, never()).deleteBySubjectAndRole(
            SubjectTypeEnum.USER, 42L, 55L, RoleSourceEnum.DIRECT.name, null, null
        )
        // native 持有分配 77：正常替换（删除后经请求的角色列表重挂）
        verify(subjectRoleRepository).deleteBySubjectAndRole(
            SubjectTypeEnum.USER, 42L, 77L, RoleSourceEnum.DIRECT.name, null, null
        )
        // 只为新增 native 角色 66 建分配行
        assertEquals(1, insertedAssignments.size)
        assertEquals(66L, insertedAssignments.single().roleId)
        assertEquals(SubjectTypeEnum.USER, insertedAssignments.single().subjectType)
    }

    // ========== 回写事件 ==========

    @Test
    fun `assign publishes ROLE_ASSIGNMENT upsert and removeFromUser publishes ROLE_ASSIGNMENT delete`() {
        `when`(roleRepository.findByIdForBinding(55L)).thenReturn(roleEntity(55L, "admin", tenantId = 100L))
        `when`(membershipRepository.findMembershipsByIds(listOf(42L)))
            .thenReturn(listOf(membership(42L, 100L, "zhangsan", externalId = "ext-42")))
        `when`(subjectRoleRepository.checkUserHasRole(42L, 55L, null)).thenReturn(0)

        service.assignToUser(userId = 42L, roleId = 55L, createdBy = 7L, spaceId = 33L)

        val upsert = events[0]
        assertEquals(BridgeEntityType.ROLE_ASSIGNMENT, upsert.entityType)
        assertEquals(BridgeWritebackOperation.UPSERT, upsert.operation)
        assertEquals(100L, upsert.tenantId)
        assertEquals(33L, upsert.spaceId)
        assertEquals(42L, upsert.subjectMembershipId)
        assertEquals("zhangsan", upsert.payload["username"])
        assertEquals("ext-42", upsert.payload["user_external_id"])
        assertEquals("admin", upsert.payload["role_code"])
        // internalId = 新 authz_subject_roles.id
        assertEquals(1, insertedAssignments.size)
        assertEquals(insertedAssignments.single().id, upsert.internalId)

        // removeFromUser → ROLE_ASSIGNMENT delete（同三键载荷）
        `when`(subjectRoleRepository.findDirectAssignmentRowIds(42L, null)).thenReturn(mapOf(55L to 900L))
        `when`(bindingRepository.findManagedInternalIds(100L, BridgeEntityType.ROLE_ASSIGNMENT, listOf(900L)))
            .thenReturn(emptySet())
        `when`(
            subjectRoleRepository.deleteBySubjectAndRole(
                SubjectTypeEnum.USER, 42L, 55L, RoleSourceEnum.DIRECT.name, null, null
            )
        ).thenReturn(1)
        `when`(roleRepository.findById(55L)).thenReturn(roleEntity(55L, "admin", tenantId = 100L))

        service.removeFromUser(userId = 42L, roleId = 55L, spaceId = null)

        val delete = events[1]
        assertEquals(BridgeEntityType.ROLE_ASSIGNMENT, delete.entityType)
        assertEquals(BridgeWritebackOperation.DELETE, delete.operation)
        assertEquals(900L, delete.internalId)
        assertEquals(42L, delete.subjectMembershipId)
        assertEquals("zhangsan", delete.payload["username"])
        assertEquals("ext-42", delete.payload["user_external_id"])
        assertEquals("admin", delete.payload["role_code"])
    }
}
