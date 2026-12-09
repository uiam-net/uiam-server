package net.uiam.authz.service.impl

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import net.uiam.authz.domain.resp.AccessRequestResp
import net.uiam.authz.repository.AccessRequestRepository
import net.uiam.authz.repository.AccessRequestRepository.AccessRequestRow
import net.uiam.authz.service.IRoleService
import net.uiam.core.domain.resp.MembershipResp
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.rest.problem.ProblemException
import java.time.LocalDateTime

/**
 * 访问申请服务状态机测试（access-request S7）。
 *
 * 钉死：自审批拒绝、非 PENDING 拒绝、PENDING 防重、并发裁定冲突报错、
 * 批准委托 assignToUser（同事务语义由 @Transactional 承担）、撤回仅限本人。
 */
class AccessRequestServiceTest {

    private val repository = Mockito.mock(AccessRequestRepository::class.java)
    private val roleService = Mockito.mock(IRoleService::class.java)
    private val membershipService = Mockito.mock<net.uiam.core.service.identity.IMembershipBaseService>(
        net.uiam.core.service.identity.IMembershipBaseService::class.java
    )
    private val service = AccessRequestService(repository, roleService, membershipService)

    // Mockito 5 空匹配器兜底（既定裁定）
    private fun anyRow(): AccessRequestRow = Mockito.any() ?: row()
    private fun anyLong(): Long = Mockito.any<Long>() ?: 1L
    private fun anyInt(): Int = Mockito.any<Int>() ?: 1

    private fun row(
        id: Long = 1L,
        requesterId: Long = 9L,
        roleId: Long = 31L,
        status: String = "PENDING",
    ) = AccessRequestRow(
        id = id,
        uuid = "req-$id",
        tenantId = 7L,
        requesterMembershipId = requesterId,
        requesterMembershipUuid = "uuid-m$requesterId",
        requesterUsername = "alice",
        roleId = roleId,
        roleUuid = "uuid-r$roleId",
        roleCode = "ops",
        justification = "需要运维角色",
        status = status,
        approverMembershipId = null,
        approverUsername = null,
        decisionNote = null,
        decidedAt = null,
        createdAt = LocalDateTime.of(2026, 9, 13, 12, 0),
    )

    private fun membership(id: Long, username: String) = MembershipResp(
        id = "uuid-m$id",
        internalId = id,
        tenantId = "uuid-t7",
        spaceId = null,
        username = username,
        memberType = "STANDARD",
        status = 1,
        isPrimary = true,
        createdAt = null as java.time.OffsetDateTime?,
        updatedAt = null as java.time.OffsetDateTime?,
    )

    private fun stubInsert() {
        Mockito.`when`(roleService.getByUuid(Mockito.anyString() ?: "uuid-r")).thenReturn(
            net.uiam.authz.domain.resp.RoleResp(
                id = "uuid-r31", internalId = 31L, tenantId = "uuid-t7",
                name = "运维角色", code = "ops", type = "builtin", status = 1, sort = 0,
                dataScope = null, dataScopeOrgIds = null, isDefault = null,
                description = null, remark = null,
                createdAt = null as java.time.OffsetDateTime?,
            )
        )
        Mockito.`when`(membershipService.getById(anyLong())).thenReturn(membership(9L, "alice"))
        Mockito.`when`(
            repository.insert(
                anyLong(), anyLong(), Mockito.anyString() ?: "u", Mockito.anyString() ?: "u",
                anyLong(), Mockito.anyString() ?: "c", Mockito.anyString() ?: "c",
                Mockito.anyString() ?: "j", anyLocalDateTime(),
                Mockito.anyString() ?: "USER", Mockito.any(), Mockito.any(), Mockito.any(),
            )
        ).thenReturn(row())
    }

    private fun anyLocalDateTime(): LocalDateTime = Mockito.any<LocalDateTime>() ?: LocalDateTime.now()

    @Test
    fun `create validates justification and rejects duplicate pending`() {
        stubInsert()
        val resp = service.create(7L, 9L, "uuid-r31", " 需要运维角色 ")
        assertEquals("PENDING", resp.status)
        assertEquals("ops", resp.role?.code)
        assertEquals("uuid-m9", resp.requester?.uuid)

        Mockito.`when`(repository.findPendingDuplicate(7L, 9L, 31L)).thenReturn(row())
        assertThrows(ProblemException::class.java) {
            service.create(7L, 9L, "uuid-r31", "再来一次")
        }
        assertThrows(ProblemException::class.java) { service.create(7L, 9L, "uuid-r31", "   ") }
    }

    @Test
    fun `unknown role rejected`() {
        Mockito.`when`(roleService.getByUuid(Mockito.anyString() ?: "x")).thenReturn(null)
        assertThrows(ProblemException::class.java) { service.create(7L, 9L, "ghost", "理由") }
    }

    @Test
    fun `approve delegates to assignToUser and self-approval blocked`() {
        Mockito.`when`(repository.findByUuid(7L, "req-1")).thenReturn(row())
        Mockito.`when`(membershipService.getById(anyLong())).thenReturn(membership(2L, "bob"))
        Mockito.`when`(
            repository.updateDecision(anyLong(), Mockito.anyString() ?: "APPROVED", anyLong(), anyStringOrNull(), anyStringOrNull(), anyLocalDateTime())
        ).thenReturn(row(status = "APPROVED"))

        val resp = service.approve(7L, 2L, "req-1", "同意")

        assertEquals("APPROVED", resp.status)
        Mockito.verify(roleService).assignToUser(userId = 9L, roleId = 31L, createdBy = 2L, spaceId = null)

        assertThrows(ProblemException::class.java) { service.approve(7L, 9L, "req-1", null) }
        Mockito.verify(roleService, Mockito.times(1)).assignToUser(Mockito.anyLong(), Mockito.anyLong(), Mockito.anyLong(), Mockito.any())
    }

    private fun anyStringOrNull(): String? = Mockito.any()

    @Test
    fun `reject and non-pending guarded`() {
        Mockito.`when`(repository.findByUuid(7L, "req-1")).thenReturn(row())
        Mockito.`when`(membershipService.getById(anyLong())).thenReturn(membership(2L, "bob"))
        Mockito.`when`(
            repository.updateDecision(anyLong(), Mockito.anyString() ?: "REJECTED", anyLong(), anyStringOrNull(), anyStringOrNull(), anyLocalDateTime())
        ).thenReturn(row(status = "REJECTED"))

        assertEquals("REJECTED", service.reject(7L, 2L, "req-1", "暂不需要").status)

        Mockito.`when`(repository.findByUuid(7L, "req-1")).thenReturn(row(status = "APPROVED"))
        assertThrows(ProblemException::class.java) { service.approve(7L, 2L, "req-1", null) }
    }

    @Test
    fun `concurrent decision conflict surfaces as business error`() {
        Mockito.`when`(repository.findByUuid(7L, "req-1")).thenReturn(row())
        Mockito.`when`(membershipService.getById(anyLong())).thenReturn(membership(2L, "bob"))
        Mockito.`when`(
            repository.updateDecision(anyLong(), Mockito.anyString() ?: "APPROVED", anyLong(), anyStringOrNull(), anyStringOrNull(), anyLocalDateTime())
        ).thenReturn(null)

        assertThrows(ProblemException::class.java) { service.approve(7L, 2L, "req-1", null) }
    }

    @Test
    fun `cancel only by owner and only pending`() {
        Mockito.`when`(repository.findByUuid(7L, "req-1")).thenReturn(row())
        Mockito.`when`(
            repository.updateDecision(anyLong(), Mockito.eq("CANCELLED") ?: "CANCELLED", anyLong(), anyStringOrNull(), anyStringOrNull(), anyLocalDateTime())
        ).thenReturn(row(status = "CANCELLED"))

        assertEquals("CANCELLED", service.cancel(7L, 9L, "req-1").status)

        assertThrows(ProblemException::class.java) { service.cancel(7L, 8L, "req-1") }
    }

    @Test
    fun `pageForTenant pushes rsql filter condition to repository`() {
        Mockito.`when`(
            repository.pageByTenant(anyLong(), anyCondition(), anySort(), anyLong(), anyLong())
        ).thenReturn(PageResult.of(emptyList<AccessRequestRepository.AccessRequestRow>(), 0L, 1L, 20L))

        service.pageForTenant(7L, null, "status==PENDING", null, 1L, 20L)

        Mockito.verify(repository).pageByTenant(
            Mockito.eq(7L), Mockito.notNull(), anySort(), Mockito.eq(1L), Mockito.eq(20L)
        )
    }

    @Test
    fun `blank filter and q yield no extra condition`() {
        Mockito.`when`(
            repository.pageByTenant(anyLong(), anyCondition(), anySort(), anyLong(), anyLong())
        ).thenReturn(PageResult.of(emptyList<AccessRequestRepository.AccessRequestRow>(), 0L, 1L, 20L))

        service.pageForTenant(7L, null, null, null, 1L, 20L)

        Mockito.verify(repository).pageByTenant(
            Mockito.eq(7L), Mockito.isNull(), anySort(), Mockito.eq(1L), Mockito.eq(20L)
        )
    }

    private fun anyCondition(): org.jooq.Condition? = Mockito.any()
    private fun anySort(): List<org.jooq.SortField<*>> = Mockito.any() ?: emptyList()
}
