package net.uiam.authz.service

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.ArgumentMatchers.any
import org.mockito.ArgumentMatchers.anyList
import org.mockito.ArgumentMatchers.anyLong
import org.mockito.Mockito.`when`
import org.mockito.Mockito.mock
import net.uiam.authz.service.impl.RoleChangeImpactService
import net.uiam.authz.service.impl.RoleSummaryGenerationService
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.oauth2.jwt.Jwt
import net.uiam.authz.controller.tenant.RoleController
import net.uiam.authz.domain.req.AssignUserRolesReq
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.resp.MembershipResp
import net.uiam.core.service.identity.IMembershipBaseService
import tech.zhenbei.unilibs.rest.problem.ProblemException

class RoleAssignUuidTest {

    private val roleService = mock(IRoleService::class.java)
    private val membershipService = mock(IMembershipBaseService::class.java)
    private val controller = RoleController(roleService, membershipService, mock(RoleSummaryGenerationService::class.java), mock(RoleChangeImpactService::class.java), org.mockito.Mockito.mock(net.uiam.core.repository.TenantRepository::class.java))

    @BeforeEach
    fun setUp() = RequestContext.setUserId(1L)

    @AfterEach
    fun tearDown() {
        RequestContext.clear()
        SecurityContextHolder.clearContext()
    }

    private fun membershipResp(internalId: Long) = MembershipResp(
        id = "membership-uuid-1",
        internalId = internalId,
        tenantId = null,
        spaceId = null,
        username = null,
        memberType = null,
        status = null,
        isPrimary = null,
        createdAt = null,
        updatedAt = null
    )

    @Test
    fun `assign resolves membership uuid to internal id`() {
        `when`(membershipService.getByUuid("membership-uuid-1")).thenReturn(membershipResp(99L))

        val count = controller.assignRolesToUser("membership-uuid-1", AssignUserRolesReq(listOf("role-uuid-1")))

        assertEquals(1, count)
        verify(roleService).replaceUserRoles(99L, listOf("role-uuid-1"), 1L, null)
    }

    @Test
    fun `assign rejects unknown uuid`() {
        `when`(membershipService.getByUuid("missing")).thenReturn(null)
        assertThrows(Exception::class.java) {
            controller.assignRolesToUser("missing", AssignUserRolesReq(listOf("role-uuid-1")))
        }
        verify(roleService, never()).replaceUserRoles(anyLong(), anyList(), anyLong(), any())
    }

    /**
     * 评审 fix 3a：机器主体（client_credentials token）无 RequestContext.userId，
     * createdBy 按 M2M_TOKEN_CLAIMS_SPEC 从 JWT `membership_id` claim 兜底。
     */
    @Test
    fun `assign falls back to jwt membership_id claim for machine principal`() {
        RequestContext.clear()
        val jwt = Jwt.withTokenValue("m2m-token")
            .header("alg", "RS256")
            .claim("membership_id", "99")
            .build()
        SecurityContextHolder.getContext().authentication =
            UsernamePasswordAuthenticationToken.authenticated(jwt, null, emptyList())
        `when`(membershipService.getByUuid("membership-uuid-1")).thenReturn(membershipResp(55L))

        val count = controller.assignRolesToUser("membership-uuid-1", AssignUserRolesReq(listOf("role-uuid-1")))

        assertEquals(1, count)
        verify(roleService).replaceUserRoles(55L, listOf("role-uuid-1"), 99L, null)
    }

    /** 人类上下文与 JWT claim 皆无 → 业务错（VALIDATION_ERROR），而非裸异常 500 */
    @Test
    fun `assign fails with business error when operator identity is unresolvable`() {
        RequestContext.clear()
        SecurityContextHolder.clearContext()

        assertThrows(ProblemException::class.java) {
            controller.assignRolesToUser("membership-uuid-1", AssignUserRolesReq(listOf("role-uuid-1")))
        }
        verify(roleService, never()).replaceUserRoles(anyLong(), anyList(), anyLong(), any())
    }
}
