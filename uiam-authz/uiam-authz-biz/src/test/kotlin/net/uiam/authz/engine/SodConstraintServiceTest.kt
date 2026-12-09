package net.uiam.authz.engine

import kotlin.test.assertEquals
import kotlin.test.assertTrue
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import net.uiam.authz.domain.entity.RoleConflictEntity
import net.uiam.authz.domain.entity.RoleEntity
import net.uiam.authz.domain.enums.RoleConflictTypeEnum
import net.uiam.authz.repository.RoleConflictRepository
import net.uiam.authz.repository.SubjectRoleRepository
import net.uiam.core.domain.enums.ErrorCodeEnum
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * RBAC2 SoD 判定服务测试：SSD 分配守卫 + DSD 激活过滤。
 */
class SodConstraintServiceTest {

    private val roleConflictRepository: RoleConflictRepository = Mockito.mock(RoleConflictRepository::class.java)
    private val subjectRoleRepository: SubjectRoleRepository = Mockito.mock(SubjectRoleRepository::class.java)

    private val service = SodConstraintService(roleConflictRepository, subjectRoleRepository)

    @BeforeEach
    fun setUpContext() {
        net.uiam.core.context.RequestContext.setTenantId(7L)
    }

    @AfterEach
    fun clearContext() {
        net.uiam.core.context.RequestContext.clear()
    }

    private fun role(id: Long, code: String, level: Int = 1) = RoleEntity(id = id, code = code, level = level)

    private fun conflict(a: Long, b: Long, type: RoleConflictTypeEnum = RoleConflictTypeEnum.SSD) =
        RoleConflictEntity(tenantId = 7L, roleIdA = a, roleIdB = b, conflictType = type.code)

    // ================================ SSD ================================

    @Test
    fun `ssd allows assignment when user has no conflicting role`() {
        Mockito.`when`(subjectRoleRepository.selectAllEffectiveRoles(100L)).thenReturn(listOf(role(1, "dev")))
        Mockito.`when`(
            roleConflictRepository.findActiveConflicts(7L, RoleConflictTypeEnum.SSD)
        ).thenReturn(listOf(conflict(2, 3)))

        // newRole=2 与现有 dev(1) 无互斥对 → 放行（不抛即通过）
        service.assertSsdAllowed(100L, role(2, "qa"), 7L)
    }

    @Test
    fun `ssd rejects assignment when counterpart role is held`() {
        Mockito.`when`(subjectRoleRepository.selectAllEffectiveRoles(100L))
            .thenReturn(listOf(role(1, "payment_maker"), role(9, "auditor")))
        Mockito.`when`(
            roleConflictRepository.findActiveConflicts(7L, RoleConflictTypeEnum.SSD)
        ).thenReturn(listOf(conflict(2, 9)))

        val ex = runCatching {
            service.assertSsdAllowed(100L, role(2, "payment_approver"), 7L)
        }.exceptionOrNull()

        assertTrue(ex is ProblemException && ex.code == ErrorCodeEnum.ROLE_CONFLICT_SSD_VIOLATION.problemCode)
        assertTrue(ex.message!!.contains("payment_approver"))
        assertTrue(ex.message!!.contains("auditor"))
    }

    @Test
    fun `ssd skips re-assignment of a role the user already holds`() {
        Mockito.`when`(subjectRoleRepository.selectAllEffectiveRoles(100L)).thenReturn(listOf(role(2, "qa")))
        Mockito.`when`(
            roleConflictRepository.findActiveConflicts(7L, RoleConflictTypeEnum.SSD)
        ).thenReturn(listOf(conflict(2, 9)))

        // 重复分配同角色：现有集合排除自身后为空 → 放行
        service.assertSsdAllowed(100L, role(2, "qa"), 7L)
    }

    @Test
    fun `ssd passes when no constraints defined`() {
        Mockito.`when`(subjectRoleRepository.selectAllEffectiveRoles(100L)).thenReturn(listOf(role(1, "dev")))
        Mockito.`when`(
            roleConflictRepository.findActiveConflicts(7L, RoleConflictTypeEnum.SSD)
        ).thenReturn(emptyList())

        service.assertSsdAllowed(100L, role(2, "qa"), 7L)
    }

    // ================================ DSD ================================

    @Test
    fun `dsd keeps higher level role and drops the weaker one`() {
        Mockito.`when`(
            roleConflictRepository.findActiveConflicts(7L, RoleConflictTypeEnum.DSD)
        ).thenReturn(listOf(conflict(10, 20, RoleConflictTypeEnum.DSD)))

        val result = service.filterDsdActivationConflicts(
            listOf(role(10, "requester", level = 1), role(20, "approver", level = 3)),
            7L,
        )

        assertEquals(listOf("approver"), result.keptRoles.map { it.code })
        assertEquals(listOf("requester"), result.droppedRoles.map { it.role.code })
        assertEquals("approver", result.droppedRoles.single().keptCounterpart.code)
    }

    @Test
    fun `dsd tie on level keeps the smaller id deterministically`() {
        Mockito.`when`(
            roleConflictRepository.findActiveConflicts(7L, RoleConflictTypeEnum.DSD)
        ).thenReturn(listOf(conflict(10, 20, RoleConflictTypeEnum.DSD)))

        val result = service.filterDsdActivationConflicts(
            listOf(role(10, "a"), role(20, "b")),
            7L,
        )

        assertEquals(listOf("a"), result.keptRoles.map { it.code })
        assertEquals(listOf("b"), result.droppedRoles.map { it.role.code })
    }

    @Test
    fun `dsd ignores pairs where only one side is activated`() {
        Mockito.`when`(
            roleConflictRepository.findActiveConflicts(7L, RoleConflictTypeEnum.DSD)
        ).thenReturn(listOf(conflict(10, 99, RoleConflictTypeEnum.DSD)))

        val result = service.filterDsdActivationConflicts(listOf(role(10, "a"), role(20, "b")), 7L)

        assertEquals(listOf("a", "b"), result.keptRoles.map { it.code })
        assertTrue(result.droppedRoles.isEmpty())
    }

    @Test
    fun `dsd chained pairs leave a conflict-free kept set`() {
        // a-b、b-c 互斥，b level 最高 → a、c 被裁，b 保留
        Mockito.`when`(
            roleConflictRepository.findActiveConflicts(7L, RoleConflictTypeEnum.DSD)
        ).thenReturn(
            listOf(
                conflict(1, 2, RoleConflictTypeEnum.DSD),
                conflict(2, 3, RoleConflictTypeEnum.DSD),
            )
        )

        val result = service.filterDsdActivationConflicts(
            listOf(role(1, "a"), role(2, "b", level = 5), role(3, "c")),
            7L,
        )

        assertEquals(listOf("b"), result.keptRoles.map { it.code })
        assertEquals(setOf("a", "c"), result.droppedRoles.map { it.role.code }.toSet())
    }

    @Test
    fun `dsd fewer than two roles is a no-op without querying`() {
        val result = service.filterDsdActivationConflicts(listOf(role(1, "a")), 7L)

        assertEquals(1, result.keptRoles.size)
        assertTrue(result.droppedRoles.isEmpty())
        Mockito.verifyNoInteractions(roleConflictRepository)
    }

    @Test
    fun `dsd query failure degrades to unfiltered`() {
        Mockito.`when`(
            roleConflictRepository.findActiveConflicts(7L, RoleConflictTypeEnum.DSD)
        ).thenThrow(IllegalStateException("db down"))

        val roles = listOf(role(1, "a"), role(2, "b"))
        val result = service.filterDsdActivationConflicts(roles, 7L)

        assertEquals(roles, result.keptRoles)
        assertTrue(result.droppedRoles.isEmpty())
    }

    // ================================ 基数（RBAC2 Cardinality） ================================

    @Test
    fun `cardinality rejects when current plus additional exceeds max`() {
        val role = RoleEntity(id = 5, code = "auditor", maxMembers = 3)
        Mockito.`when`(subjectRoleRepository.countDirectSubjectsByRole(5L)).thenReturn(2)

        val ex = runCatching { service.assertRoleCardinalityAllowed(role, 2) }.exceptionOrNull()

        assertTrue(ex is ProblemException && ex.code == ErrorCodeEnum.ROLE_CARDINALITY_EXCEEDED.problemCode)
        assertTrue(ex.message!!.contains("auditor"))
    }

    @Test
    fun `cardinality passes when exactly reaching the limit`() {
        val role = RoleEntity(id = 5, code = "auditor", maxMembers = 3)
        Mockito.`when`(subjectRoleRepository.countDirectSubjectsByRole(5L)).thenReturn(2)

        // 2 + 1 == 3，不超
        service.assertRoleCardinalityAllowed(role, 1)
    }

    @Test
    fun `cardinality unlimited when max members is null`() {
        val role = RoleEntity(id = 5, code = "dev", maxMembers = null)
        Mockito.`when`(subjectRoleRepository.countDirectSubjectsByRole(5L)).thenReturn(999)

        service.assertRoleCardinalityAllowed(role, 100)
        Mockito.verify(subjectRoleRepository, Mockito.never()).countDirectSubjectsByRole(Mockito.anyLong())
    }

    @Test
    fun `cardinality skips query when additional is zero`() {
        val role = RoleEntity(id = 5, code = "dev", maxMembers = 1)

        service.assertRoleCardinalityAllowed(role, 0)

        Mockito.verify(subjectRoleRepository, Mockito.never()).countDirectSubjectsByRole(Mockito.anyLong())
    }
}
