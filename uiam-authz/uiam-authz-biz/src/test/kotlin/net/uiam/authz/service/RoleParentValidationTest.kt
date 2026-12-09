package net.uiam.authz.service

import kotlin.test.assertTrue
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import org.springframework.context.ApplicationEventPublisher
import net.uiam.authz.domain.entity.RoleEntity
import net.uiam.authz.domain.req.CreateRoleReq
import net.uiam.authz.domain.req.UpdateRoleReq
import net.uiam.authz.engine.SodConstraintService
import net.uiam.authz.repository.PermissionRepository
import net.uiam.authz.repository.RoleDataPermissionRepository
import net.uiam.authz.repository.RolePermissionRepository
import net.uiam.authz.repository.RoleRepository
import net.uiam.authz.repository.SubjectRoleRepository
import net.uiam.authz.service.impl.RoleServiceImpl
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.repository.TenantRepository
import net.uiam.core.service.system.ITenantQueryService
import tech.zhenbei.unilibs.rest.problem.ProblemException
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import java.time.Instant

/**
 * RBAC1 角色父级校验测试：可见性 / 非自身 / 环检测 / 删除阻断。
 */
class RoleParentValidationTest {

    private val roleRepository: RoleRepository = Mockito.mock(RoleRepository::class.java)
    private val subjectRoleRepository: SubjectRoleRepository = Mockito.mock(SubjectRoleRepository::class.java)
    private val rolePermissionRepository: RolePermissionRepository = Mockito.mock(RolePermissionRepository::class.java)
    private val roleDataPermissionRepository: RoleDataPermissionRepository = Mockito.mock(RoleDataPermissionRepository::class.java)
    private val tenantQueryService: ITenantQueryService = Mockito.mock(ITenantQueryService::class.java)

    private val service = RoleServiceImpl(
        Mockito.mock(TenantRepository::class.java),
        Mockito.mock(MembershipRepository::class.java),
        SnowflakeIdGenerator(workerId = 1, epoch = Instant.parse("2026-01-01T00:00:00Z")),
        Mockito.mock(IPermissionService::class.java),
        tenantQueryService,
        roleRepository,
        Mockito.mock(PermissionRepository::class.java),
        subjectRoleRepository,
        rolePermissionRepository,
        roleDataPermissionRepository,
        Mockito.mock(PermissionCacheManagementService::class.java),
        Mockito.mock(ApplicationEventPublisher::class.java),
        Mockito.mock(SodConstraintService::class.java),
    )

    @BeforeEach
    fun setUpContext() {
        RequestContext.setTenant(7L, "t7")
        RequestContext.setUserId(42L)
        // toResp 计数依赖
        Mockito.`when`(subjectRoleRepository.countByRoleId(Mockito.anyLong())).thenReturn(0)
        Mockito.`when`(rolePermissionRepository.countByRoleId(Mockito.anyLong())).thenReturn(0L)
    }

    @AfterEach
    fun clearContext() {
        RequestContext.clear()
    }

    private fun role(uuid: String, id: Long, parent: Long? = null, tenantId: Long = 7L) =
        RoleEntity(id = id, uuid = uuid, tenantId = tenantId, code = "r$id", parentRoleId = parent)

    private fun createReq(parentUuid: String? = null, maxMembers: Int? = null) = CreateRoleReq(
        tenantId = 7L,
        name = "n",
        code = null,
        parentRoleUuid = parentUuid,
        maxMembers = maxMembers,
    )

    private fun updateReq(id: Long, parentUuid: String?) = UpdateRoleReq(
        id = id,
        name = "n",
        code = null,
        parentRoleUuid = parentUuid,
        dataScope = null,
        dataScopeOrgIds = null,
        isDefault = null,
        description = null,
        sort = null,
        remark = null,
    )

    @Test
    fun `create with unknown parent uuid is rejected`() {
        Mockito.`when`(roleRepository.findByUuid("nope")).thenReturn(null)

        val ex = runCatching {
            service.create(createReq("nope"))
        }.exceptionOrNull()

        assertTrue(ex is ProblemException && ex.code == ErrorCodeEnum.ROLE_PARENT_INVALID.problemCode)
    }

    @Test
    fun `create with cross tenant parent is rejected`() {
        Mockito.`when`(roleRepository.findByUuid("u99")).thenReturn(role("u99", 99, tenantId = 66L))

        val ex = runCatching {
            service.create(createReq("u99"))
        }.exceptionOrNull()

        assertTrue(ex is ProblemException && ex.code == ErrorCodeEnum.ROLE_PARENT_INVALID.problemCode)
    }

    @Test
    fun `create with builtin global parent is allowed and echoed in resp`() {
        Mockito.`when`(roleRepository.findByUuid("u0")).thenReturn(role("u0", 3, tenantId = 0L))
        Mockito.`when`(roleRepository.findByIdForBinding(3L)).thenReturn(role("u0", 3, tenantId = 0L))

        val resp = service.create(createReq("u0"))

        assertTrue(resp.parentRoleUuid == "u0", "resp 应回显父角色 uuid，实际: ${resp.parentRoleUuid}")
    }

    @Test
    fun `update setting self as parent is rejected as cycle`() {
        Mockito.`when`(roleRepository.findById(10L)).thenReturn(role("u10", 10))
        Mockito.`when`(roleRepository.findByUuid("u10")).thenReturn(role("u10", 10))

        val ex = runCatching {
            service.update(updateReq(10L, "u10"))
        }.exceptionOrNull()

        assertTrue(ex is ProblemException && ex.code == ErrorCodeEnum.ROLE_PARENT_CYCLE.problemCode)
    }

    @Test
    fun `update creating an indirect cycle is rejected`() {
        // 现状：20 的父是 10；把 10 的父设为 20 会成环（20 → 10 → 20）
        Mockito.`when`(roleRepository.findById(10L)).thenReturn(role("u10", 10))
        Mockito.`when`(roleRepository.findByUuid("u20")).thenReturn(role("u20", 20, parent = 10))
        Mockito.`when`(roleRepository.findByIdForBinding(20L)).thenReturn(role("u20", 20, parent = 10))
        Mockito.`when`(roleRepository.findByIdForBinding(10L)).thenReturn(role("u10", 10))

        val ex = runCatching {
            service.update(updateReq(10L, "u20"))
        }.exceptionOrNull()

        assertTrue(ex is ProblemException && ex.code == ErrorCodeEnum.ROLE_PARENT_CYCLE.problemCode)
    }

    @Test
    fun `update with valid parent resolves and echoes in resp`() {
        Mockito.`when`(roleRepository.findById(10L)).thenReturn(role("u10", 10))
        Mockito.`when`(roleRepository.findByUuid("u30")).thenReturn(role("u30", 30))
        Mockito.`when`(roleRepository.findByIdForBinding(30L)).thenReturn(role("u30", 30))

        val resp = service.update(updateReq(10L, "u30"))

        assertTrue(resp.parentRoleUuid == "u30", "resp 应回显父角色 uuid，实际: ${resp.parentRoleUuid}")
    }

    @Test
    fun `update with null parent detaches to root without error`() {
        Mockito.`when`(roleRepository.findById(10L)).thenReturn(role("u10", 10, parent = 30))

        service.update(updateReq(10L, null))
        // 无异常即通过（parentRoleId 置 null）
    }

    @Test
    fun `delete blocked while child roles exist`() {
        Mockito.`when`(roleRepository.findById(10L)).thenReturn(role("u10", 10))
        Mockito.`when`(subjectRoleRepository.countDirectSubjectsByRole(10L)).thenReturn(0)
        Mockito.`when`(subjectRoleRepository.selectOrganizationsByRole(10L)).thenReturn(emptyList())
        Mockito.`when`(roleRepository.countDirectChildren(10L)).thenReturn(2)

        val ex = runCatching { service.delete(10L) }.exceptionOrNull()

        assertTrue(ex is ProblemException && ex.code == ErrorCodeEnum.ROLE_HAS_CHILDREN.problemCode)
    }

    // ================================ 基数（RBAC2）字段校验 ================================

    @Test
    fun `create with zero max members is rejected`() {
        val ex = runCatching { service.create(createReq(maxMembers = 0)) }.exceptionOrNull()

        assertTrue(ex is ProblemException && ex.code == ErrorCodeEnum.VALIDATION_ERROR.problemCode)
    }

    @Test
    fun `create with negative max members is rejected`() {
        val ex = runCatching { service.create(createReq(maxMembers = -3)) }.exceptionOrNull()

        assertTrue(ex is ProblemException && ex.code == ErrorCodeEnum.VALIDATION_ERROR.problemCode)
    }

    @Test
    fun `create with valid max members is echoed in resp`() {
        val resp = service.create(createReq(maxMembers = 5))

        assertTrue(resp.maxMembers == 5, "resp 应回显基数上限，实际: ${resp.maxMembers}")
    }
}
