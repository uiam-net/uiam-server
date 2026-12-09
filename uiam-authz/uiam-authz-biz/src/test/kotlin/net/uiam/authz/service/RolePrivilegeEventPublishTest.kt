package net.uiam.authz.service

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import org.mockito.Mockito.verify
import org.springframework.context.ApplicationEventPublisher
import net.uiam.authz.domain.entity.RoleEntity
import net.uiam.authz.domain.entity.SubjectRoleEntity
import net.uiam.authz.domain.enums.SubjectTypeEnum
import net.uiam.authz.domain.event.PrivilegeChangedEvent
import net.uiam.authz.repository.PermissionRepository
import net.uiam.authz.repository.RoleDataPermissionRepository
import net.uiam.authz.repository.RolePermissionRepository
import net.uiam.authz.repository.RoleRepository
import net.uiam.authz.repository.SubjectRoleRepository
import net.uiam.authz.service.impl.RoleServiceImpl
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.repository.TenantRepository
import net.uiam.core.service.system.ITenantQueryService
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import java.time.Instant

/**
 * 特权变更事件发布测试（privilege-anomaly P15）。
 *
 * 验证 RoleServiceImpl 各赋权/回收路径发布 PrivilegeChangedEvent：
 * changeType/主体/租户字段正确、REVOKE 也在列；事件发布失败不得影响主流程返回值。
 */
class RolePrivilegeEventPublishTest {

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

    // Mockito 5 any(Class) 对非空 Kotlin 参数返回 null 会 NPE —— elvis 占位（同 anyRequest() 裁定）
    private fun anySubjectRole(): SubjectRoleEntity = org.mockito.Mockito.any() ?: SubjectRoleEntity()
    private fun anyEvent(): PrivilegeChangedEvent = org.mockito.Mockito.any() ?: PrivilegeChangedEvent(
        changeType = "", operatorId = null, operatorUsername = null,
        targetType = "USER", targetId = 0L, targetUsername = null,
        roleId = null, roleCode = null, permissionCount = 0, tenantId = null
    )

    // Mockito 5 capture() 对引用类型返回 null —— 泛型 captor 用 doReturn 风格绕开重载歧义
    private fun capturedEvents(): List<PrivilegeChangedEvent> {
        val captor = ArgumentCaptor.forClass(PrivilegeChangedEvent::class.java)
        verify(eventPublisher, org.mockito.Mockito.atLeastOnce()).publishEvent(captor.capture())
        @Suppress("UNCHECKED_CAST")
        return captor.allValues as List<PrivilegeChangedEvent>
    }

    private fun roleEntity(id: Long, code: String?): RoleEntity = RoleEntity(
        id = id,
        uuid = "role-uuid-$id",
        code = code,
        name = "角色$id"
    )

    private fun membership(id: Long, tenantId: Long, username: String?): MembershipEntity = MembershipEntity(
        id = id,
        uuid = "m-$id",
        tenantId = tenantId,
        username = username
    )

    @Test
    fun `assignToUser publishes grant role event with member and role facts`() {
        `when`(roleRepository.findByIdForBinding(55L)).thenReturn(roleEntity(55L, "admin"))
        `when`(membershipRepository.findMembershipsByIds(listOf(42L)))
            .thenReturn(listOf(membership(42L, 100L, "zhangsan")))
        `when`(subjectRoleRepository.checkUserHasRole(42L, 55L, null)).thenReturn(0)
        `when`(subjectRoleRepository.insert(anySubjectRole()))
            .thenReturn(1)

        val inserted = service.assignToUser(userId = 42L, roleId = 55L, createdBy = 7L, spaceId = null)

        assertEquals(true, inserted)
        val events = capturedEvents()
        assertEquals(1, events.size)
        with(events[0]) {
            assertEquals("GRANT_ROLE", changeType)
            assertEquals("USER", targetType)
            assertEquals(42L, targetId)
            assertEquals("zhangsan", targetUsername)
            assertEquals(55L, roleId)
            assertEquals("admin", roleCode)
            assertEquals(100L, tenantId)
            assertEquals(7L, operatorId)
            assertEquals("operator", operatorUsername)
        }
    }

    @Test
    fun `removeFromUser publishes revoke role event only when deleted`() {
        `when`(
            subjectRoleRepository.deleteBySubjectAndRole(
                subjectType = SubjectTypeEnum.USER,
                subjectId = 42L,
                roleId = 55L,
                sourceType = "DIRECT",
                sourceOrgId = null,
                spaceId = null
            )
        ).thenReturn(1)

        assertEquals(true, service.removeFromUser(42L, 55L, null))
        assertEquals("REVOKE_ROLE", capturedEvents()[0].changeType)
    }

    @Test
    fun `removeFromUser no event when nothing deleted`() {
        `when`(
            subjectRoleRepository.deleteBySubjectAndRole(
                subjectType = SubjectTypeEnum.USER,
                subjectId = 42L,
                roleId = 55L,
                sourceType = "DIRECT",
                sourceOrgId = null,
                spaceId = null
            )
        ).thenReturn(0)

        assertEquals(false, service.removeFromUser(42L, 55L, null))
        org.mockito.Mockito.verifyNoInteractions(eventPublisher)
    }

    @Test
    fun `addUsersToRole publishes one grant per newly inserted member`() {
        `when`(roleRepository.findById(66L)).thenReturn(roleEntity(66L, "auditor"))
        `when`(roleRepository.findByIdForBinding(66L)).thenReturn(roleEntity(66L, "auditor"))
        `when`(subjectRoleRepository.countByRoleId(org.mockito.ArgumentMatchers.anyLong())).thenReturn(0)
        `when`(rolePermissionRepository.countByRoleId(org.mockito.ArgumentMatchers.anyLong())).thenReturn(0L)
        `when`(subjectRoleRepository.findByRoleAndUserIds(66L, listOf(1L, 2L))).thenReturn(emptyList())
        `when`(membershipRepository.findMembershipsByIds(listOf(1L, 2L)))
            .thenReturn(listOf(membership(1L, 100L, "alice"), membership(2L, 100L, "bob")))
        `when`(subjectRoleRepository.batchInsert(org.mockito.ArgumentMatchers.anyList())).thenReturn(2)

        val added = service.addUsersToRole(66L, listOf("1", "2"))

        assertEquals(2, added)
        val events = capturedEvents()
        assertEquals(2, events.size)
        assertEquals(setOf("alice", "bob"), events.mapNotNull { it.targetUsername }.toSet())
        assertEquals(listOf("GRANT_ROLE", "GRANT_ROLE"), events.map { it.changeType })
    }

    @Test
    fun `assignPermissions publishes grant permission with count`() {
        `when`(roleRepository.findById(66L)).thenReturn(roleEntity(66L, "auditor"))
        `when`(subjectRoleRepository.countByRoleId(org.mockito.ArgumentMatchers.anyLong())).thenReturn(0)
        `when`(rolePermissionRepository.countByRoleId(org.mockito.ArgumentMatchers.anyLong())).thenReturn(0L)

        service.assignPermissions(66L, listOf("111", "222"), createdBy = 7L)

        val event = capturedEvents()[0]
        assertEquals("GRANT_PERMISSION", event.changeType)
        assertEquals("ROLE", event.targetType)
        assertEquals(66L, event.targetId)
        assertEquals(66L, event.roleId)
        assertEquals("auditor", event.roleCode)
        assertEquals(2, event.permissionCount)
    }

    @Test
    fun `clearPermissions publishes revoke with removed count`() {
        `when`(rolePermissionRepository.countByRoleId(66L)).thenReturn(3L)

        service.clearPermissions(66L)

        val event = capturedEvents()[0]
        assertEquals("REVOKE_PERMISSION", event.changeType)
        assertEquals(66L, event.roleId)
        assertEquals(3, event.permissionCount)
    }

    @Test
    fun `publisher failure does not break the assign flow`() {
        `when`(roleRepository.findByIdForBinding(55L)).thenReturn(roleEntity(55L, "admin"))
        `when`(membershipRepository.findMembershipsByIds(listOf(42L)))
            .thenReturn(listOf(membership(42L, 100L, "zhangsan")))
        `when`(subjectRoleRepository.checkUserHasRole(42L, 55L, null)).thenReturn(0)
        `when`(subjectRoleRepository.insert(anySubjectRole()))
            .thenReturn(1)
        org.mockito.Mockito.doThrow(RuntimeException("事件总线不可用"))
            .`when`(eventPublisher)
            .publishEvent(anyEvent())

        val inserted = service.assignToUser(userId = 42L, roleId = 55L, createdBy = 7L, spaceId = null)

        assertEquals(true, inserted)
    }

    @Test
    fun `event without request context still carries target facts`() {
        RequestContext.clear()
        `when`(roleRepository.findByIdForBinding(55L)).thenReturn(roleEntity(55L, "admin"))
        `when`(membershipRepository.findMembershipsByIds(listOf(42L)))
            .thenReturn(listOf(membership(42L, 100L, "zhangsan")))
        `when`(subjectRoleRepository.checkUserHasRole(42L, 55L, null)).thenReturn(0)
        `when`(subjectRoleRepository.insert(anySubjectRole()))
            .thenReturn(1)

        service.assignToUser(userId = 42L, roleId = 55L, createdBy = 0L, spaceId = null)

        val event = capturedEvents()[0]
        assertNull(event.operatorId)
        assertNull(event.operatorUsername)
        assertNotNull(event.targetUsername)
        assertEquals(100L, event.tenantId)
    }
}
