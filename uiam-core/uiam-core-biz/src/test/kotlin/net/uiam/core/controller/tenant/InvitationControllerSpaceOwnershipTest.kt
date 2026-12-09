package net.uiam.core.controller.tenant

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.mockito.Mockito.verify
import org.mockito.Mockito.verifyNoInteractions
import org.mockito.Mockito.`when`
import net.uiam.core.domain.resp.SpaceInvitationResp
import net.uiam.core.domain.resp.SpaceResp
import net.uiam.core.repository.RequestContextTestSupport
import net.uiam.core.service.space.ISpaceInvitationService
import net.uiam.core.service.user.ISpaceService
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * 邀请管理的空间归属校验（2026-10-03 P0 防跨租户加固）。
 *
 * 修复前 `requireSpaceInternalId` 只按 uuid 解析空间、不校验归属租户：
 * 拿他租户的 space uuid 就能读取/创建他租户的邀请（IDOR）。
 * 显式 spaceId 参数路径必须在 controller 层校验归属；
 * X-Space-Id 头路径已由 SpaceContextFilter 的 bindTenantOrFail 覆盖，不在本测试范围。
 */
class InvitationControllerSpaceOwnershipTest {

    private val invitationService: ISpaceInvitationService = mock(ISpaceInvitationService::class.java)
    private val spaceService: ISpaceService = mock(ISpaceService::class.java)
    private val controller = InvitationController(invitationService, spaceService)

    private val currentTenantId = 100L
    private val otherTenantSpaceUuid = "01971d83-86fa-72d7-84e2-aaaaaaaaaaaa"
    private val ownSpaceUuid = "01971d83-86fa-72d7-84e2-bbbbbbbbbbbb"

    private fun spaceResp(uuid: String, internalId: Long, internalTenantId: Long?) = SpaceResp(
        id = uuid,
        internalId = internalId,
        code = "space-$internalId",
        name = "Space $internalId",
        tenantId = "01971d83-86fa-72d7-84e2-cccccccccccc",
        internalTenantId = internalTenantId,
        description = null,
        status = 1,
        createdAt = "2026-01-01T00:00:00+08:00",
        updatedAt = "2026-01-01T00:00:00+08:00"
    )

    private fun invitationResp() = SpaceInvitationResp(
        id = "01971d83-86fa-72d7-84e2-dddddddddddd",
        internalId = 7L,
        spaceId = ownSpaceUuid,
        tenantId = "01971d83-86fa-72d7-84e2-cccccccccccc",
        internalSpaceId = 5L,
        internalTenantId = currentTenantId,
        code = "ABCD1234EFGH5678",
        memberType = "staff",
        email = null,
        maxUses = 1,
        usedCount = 0,
        status = 1,
        expiresAt = null,
        createdBy = null,
        internalCreatedBy = null,
        createdAt = java.time.OffsetDateTime.now(),
        updatedAt = java.time.OffsetDateTime.now()
    )

    @Test
    fun `create invitation rejects space belonging to another tenant`() =
        RequestContextTestSupport.withTenant(currentTenantId) {
            `when`(spaceService.getByUuid(otherTenantSpaceUuid))
                .thenReturn(spaceResp(otherTenantSpaceUuid, 5L, internalTenantId = 999L))

            val ex = assertThrows(ProblemException::class.java) {
                controller.createInvitation(
                    InvitationController.CreateInvitationRequest(spaceId = otherTenantSpaceUuid)
                )
            }

            assertTrue(ex.message!!.contains("空间不属于当前租户"))
            verifyNoInteractions(invitationService)
        }

    @Test
    fun `create invitation accepts space of current tenant and forwards internal ids`() =
        RequestContextTestSupport.withTenant(currentTenantId) {
            `when`(spaceService.getByUuid(ownSpaceUuid))
                .thenReturn(spaceResp(ownSpaceUuid, 5L, internalTenantId = currentTenantId))
            `when`(
                invitationService.createInvitation(5L, currentTenantId, "staff", null, 1, null, null)
            ).thenReturn(invitationResp())

            val result = controller.createInvitation(
                InvitationController.CreateInvitationRequest(spaceId = ownSpaceUuid)
            )

            assertEquals("ABCD1234EFGH5678", result.code)
        }

    @Test
    fun `list invitations rejects space belonging to another tenant`() =
        RequestContextTestSupport.withTenant(currentTenantId) {
            `when`(spaceService.getByUuid(otherTenantSpaceUuid))
                .thenReturn(spaceResp(otherTenantSpaceUuid, 5L, internalTenantId = 999L))

            val ex = assertThrows(ProblemException::class.java) {
                controller.listInvitations(spaceIdParam = otherTenantSpaceUuid)
            }

            assertTrue(ex.message!!.contains("空间不属于当前租户"))
            verifyNoInteractions(invitationService)
        }

    @Test
    fun `list invitations accepts space of current tenant`() =
        RequestContextTestSupport.withTenant(currentTenantId) {
            `when`(spaceService.getByUuid(ownSpaceUuid))
                .thenReturn(spaceResp(ownSpaceUuid, 5L, internalTenantId = currentTenantId))
            `when`(invitationService.listBySpaceId(5L)).thenReturn(listOf(invitationResp()))

            val result = controller.listInvitations(spaceIdParam = ownSpaceUuid)

            assertEquals(1, result.data.size)
            verify(invitationService).listBySpaceId(5L)
        }
}
