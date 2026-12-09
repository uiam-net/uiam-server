package net.uiam.authz.service

import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import org.springframework.cache.concurrent.ConcurrentMapCacheManager
import net.uiam.authz.domain.entity.RoleConflictEntity
import net.uiam.authz.domain.entity.RoleEntity
import net.uiam.authz.domain.req.CreateRoleConflictReq
import net.uiam.authz.domain.req.UpdateRoleConflictReq
import net.uiam.authz.repository.RoleConflictRepository
import net.uiam.authz.repository.RoleRepository
import net.uiam.authz.service.impl.RoleConflictService
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * 角色互斥约束管理服务校验测试（RBAC2 SoD）。
 */
class RoleConflictServiceValidationTest {

    private val conflictRepository: RoleConflictRepository = Mockito.mock(RoleConflictRepository::class.java)
    private val roleRepository: RoleRepository = Mockito.mock(RoleRepository::class.java)
    private val cacheManager = ConcurrentMapCacheManager()

    private val service = RoleConflictService(
        roleConflictRepository = conflictRepository,
        roleRepository = roleRepository,
        cacheManager = cacheManager,
    )

    @BeforeEach
    fun setUpContext() {
        RequestContext.setTenant(7L, "t7")
        RequestContext.setUserId(42L)
    }

    @AfterEach
    fun clearContext() {
        RequestContext.clear()
    }

    private fun role(uuid: String, id: Long, tenantId: Long = 7L, code: String = "role-$id") =
        RoleEntity(id = id, uuid = uuid, tenantId = tenantId, code = code, name = "Role $id")

    private fun createReq(
        aUuid: String = "ua",
        bUuid: String = "ub",
        type: String = "SSD",
    ) = CreateRoleConflictReq(roleAUuid = aUuid, roleBUuid = bUuid, conflictType = type, description = "maker vs approver")

    private fun stubRoles(vararg roles: RoleEntity) {
        roles.forEach { r ->
            Mockito.`when`(roleRepository.findByUuid(r.uuid!!)).thenReturn(r)
        }
    }

    @Test
    fun `invalid conflict type is rejected`() {
        stubRoles(role("ua", 10), role("ub", 20))

        val ex = runCatching { service.create(createReq(type = "MIXED")) }.exceptionOrNull()

        assertTrue(ex is ProblemException && ex.code == ErrorCodeEnum.ROLE_CONFLICT_ROLES_INVALID.problemCode)
    }

    @Test
    fun `unknown role uuid is rejected`() {
        Mockito.`when`(roleRepository.findByUuid("ua")).thenReturn(null)

        val ex = runCatching { service.create(createReq()) }.exceptionOrNull()

        assertTrue(ex is ProblemException && ex.code == ErrorCodeEnum.ROLE_CONFLICT_ROLES_INVALID.problemCode)
    }

    @Test
    fun `same role twice is rejected`() {
        stubRoles(role("ua", 10))

        val ex = runCatching { service.create(createReq(aUuid = "ua", bUuid = "ua")) }.exceptionOrNull()

        assertTrue(ex is ProblemException && ex.code == ErrorCodeEnum.ROLE_CONFLICT_ROLES_INVALID.problemCode)
    }

    @Test
    fun `role from another tenant is rejected`() {
        stubRoles(role("ua", 10), role("ub", 20, tenantId = 99L))

        val ex = runCatching { service.create(createReq()) }.exceptionOrNull()

        assertTrue(ex is ProblemException && ex.code == ErrorCodeEnum.ROLE_CONFLICT_ROLES_INVALID.problemCode)
    }

    @Test
    fun `builtin global role tenant 0 is referenceable`() {
        stubRoles(role("ua", 10), role("ub", 20, tenantId = 0L))
        Mockito.`when`(conflictRepository.countByPair(7L, 10, 20)).thenReturn(0)
        Mockito.`when`(conflictRepository.insert(Mockito.any() ?: RoleConflictEntity())).thenAnswer { it.getArgument(0) }
        Mockito.`when`(roleRepository.findRolesByIdsForBinding(listOf(10L, 20L))).thenReturn(emptyList())

        val resp = service.create(createReq())

        assertEquals("ssd", resp.conflictType)
        assertEquals("maker vs approver", resp.description)
    }

    @Test
    fun `duplicated pair is rejected`() {
        stubRoles(role("ua", 10), role("ub", 20))
        Mockito.`when`(conflictRepository.countByPair(7L, 10, 20)).thenReturn(1)

        val ex = runCatching { service.create(createReq()) }.exceptionOrNull()

        assertTrue(ex is ProblemException && ex.code == ErrorCodeEnum.ROLE_CONFLICT_DUPLICATED.problemCode)
    }

    @Test
    fun `create canonicalizes pair order regardless of request order`() {
        // 请求里 b(5) < a(30)，落库应规范为 roleA=5, roleB=30
        stubRoles(role("ua", 30), role("ub", 5))
        Mockito.`when`(conflictRepository.countByPair(7L, 5, 30)).thenReturn(0)
        var inserted: RoleConflictEntity? = null
        Mockito.`when`(conflictRepository.insert(Mockito.any() ?: RoleConflictEntity())).thenAnswer {
            it.getArgument<RoleConflictEntity>(0).also { inserted = it }
        }
        Mockito.`when`(roleRepository.findRolesByIdsForBinding(listOf(5L, 30L))).thenReturn(emptyList())

        service.create(createReq())

        assertEquals(5L, inserted?.roleIdA)
        assertEquals(30L, inserted?.roleIdB)
    }

    @Test
    fun `update changes type description and enabled`() {
        Mockito.`when`(conflictRepository.findByUuid("uc")).thenReturn(
            RoleConflictEntity(id = 1L, uuid = "uc", tenantId = 7L, roleIdA = 5, roleIdB = 30, conflictType = "ssd")
        )
        Mockito.`when`(conflictRepository.update(Mockito.any() ?: RoleConflictEntity())).thenAnswer { it.getArgument(0) }
        Mockito.`when`(roleRepository.findRolesByIdsForBinding(listOf(5L, 30L))).thenReturn(emptyList())

        val resp = service.update("uc", UpdateRoleConflictReq(conflictType = "dsd", description = "d2", enabled = false))

        assertEquals("dsd", resp.conflictType)
        assertEquals(false, resp.enabled)
    }

    @Test
    fun `update unknown uuid is rejected`() {
        Mockito.`when`(conflictRepository.findByUuid("nope")).thenReturn(null)

        val ex = runCatching { service.update("nope", UpdateRoleConflictReq(conflictType = "dsd")) }.exceptionOrNull()

        assertTrue(ex is ProblemException && ex.code == ErrorCodeEnum.ROLE_CONFLICT_NOT_FOUND.problemCode)
    }

    @Test
    fun `delete unknown uuid is rejected`() {
        Mockito.`when`(conflictRepository.findByUuid("nope")).thenReturn(null)

        val ex = runCatching { service.delete("nope") }.exceptionOrNull()

        assertTrue(ex is ProblemException && ex.code == ErrorCodeEnum.ROLE_CONFLICT_NOT_FOUND.problemCode)
    }

    @Test
    fun `getByUuid missing returns null`() {
        Mockito.`when`(conflictRepository.findByUuid("nope")).thenReturn(null)

        assertNull(service.getByUuid("nope"))
    }

    @Test
    fun `briefs resolve role uuid code and name`() {
        Mockito.`when`(conflictRepository.findByUuid("uc")).thenReturn(
            RoleConflictEntity(id = 1L, uuid = "uc", tenantId = 7L, roleIdA = 5, roleIdB = 30, conflictType = "ssd")
        )
        Mockito.`when`(roleRepository.findRolesByIdsForBinding(listOf(5L, 30L))).thenReturn(
            listOf(role("u5", 5), role("u30", 30))
        )

        val resp = service.getByUuid("uc")!!

        assertEquals("u5", resp.roleA?.uuid)
        assertEquals("role-5", resp.roleA?.code)
        assertEquals("u30", resp.roleB?.uuid)
    }
}
