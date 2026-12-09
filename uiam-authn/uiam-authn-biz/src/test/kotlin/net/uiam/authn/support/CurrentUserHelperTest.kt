package net.uiam.authn.support

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.repository.MembershipRepository
import tech.zhenbei.unilibs.rest.problem.ProblemException

class CurrentUserHelperTest {

    @AfterEach
    fun cleanup() {
        SecurityContextHolder.clearContext()
        RequestContext.clear()
    }

    @Test
    fun `getCurrentUserContext returns context from jwt claims and membership lookup`() {
        val membershipId = 100L
        val identityId = 200L
        val tenantId = 10L
        val spaceId = 50L

        val jwt = Jwt.withTokenValue("t")
            .header("alg", "none").claim("membership_id", membershipId.toString()).build()
        SecurityContextHolder.getContext().authentication = JwtAuthenticationToken(jwt)

        // 使用真实的 RequestContext ThreadLocal setter，验证真实行为（RequestContext 是 Kotlin
        // object，方法非 @JvmStatic，无法 mockStatic）。
        RequestContext.setTenant(tenantId, "test-tenant")
        RequestContext.setSpaceId(spaceId)

        val membership = MembershipEntity(identityId = identityId)
        val membershipRepo = Mockito.mock(MembershipRepository::class.java)
        Mockito.`when`(membershipRepo.findMembershipById(membershipId)).thenReturn(membership)

        val helper = CurrentUserHelper(membershipRepo)
        val ctx = helper.getCurrentUserContext()

        assertEquals(membershipId, ctx.membershipId)
        assertEquals(identityId, ctx.identityId)
        assertEquals(tenantId, ctx.tenantId)
        assertEquals(spaceId, ctx.spaceId)
    }

    @Test
    fun `getCurrentUserContext throws when jwt has no membership_id`() {
        // JWT 要求至少包含一个 claim（claims cannot be empty）。这里加一个无关 claim，
        // 确保 token 中确实没有 membership_id。
        val jwt = Jwt.withTokenValue("t").header("alg", "none").claim("sub", "x").build()
        SecurityContextHolder.getContext().authentication = JwtAuthenticationToken(jwt)

        val membershipRepo = Mockito.mock(MembershipRepository::class.java)
        val helper = CurrentUserHelper(membershipRepo)

        val ex = assertThrows(ProblemException::class.java) { helper.getCurrentUserContext() }
        assertEquals(ErrorCodeEnum.AUTHENTICATION_FAILED.problemCode, ex.code)
    }

    @Test
    fun `getCurrentUserContext throws authentication_failed when membership not found`() {
        val jwt = Jwt.withTokenValue("t")
            .header("alg", "none").claim("membership_id", "999").build()
        SecurityContextHolder.getContext().authentication = JwtAuthenticationToken(jwt)

        val membershipRepo = Mockito.mock(MembershipRepository::class.java)
        Mockito.`when`(membershipRepo.findMembershipById(999L)).thenReturn(null)

        val helper = CurrentUserHelper(membershipRepo)

        // 统一错误出口：membership 查不到是主体失效（token 里的 membership_id 无对应行），
        // 必须是 401 authentication_failed，而不是裸 IllegalStateException 落 500。
        val ex = assertThrows(ProblemException::class.java) { helper.getCurrentUserContext() }
        assertEquals(ErrorCodeEnum.AUTHENTICATION_FAILED.problemCode, ex.code)
    }
}
