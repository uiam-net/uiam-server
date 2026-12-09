package net.uiam.connector.core.controller

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Nested
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.Mockito.`when`
import org.mockito.Mockito.verify
import org.mockito.Mockito.verifyNoInteractions
import net.uiam.connector.core.domain.entity.SocialIdentityEntity
import net.uiam.connector.core.domain.req.ConnectorCallbackReq
import net.uiam.connector.core.service.SocialLoginService
import net.uiam.core.domain.entity.IdentityEntity
import net.uiam.core.domain.entity.SpaceEntity
import net.uiam.core.repository.IdentityRepository
import net.uiam.core.repository.SpaceRepository
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken
import org.springframework.test.util.ReflectionTestUtils
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * [ConnectorController] 自助绑定 / 解绑 / 列举的所有权契约（R16）。
 *
 * 目标身份取自请求参数 `user_id`（身份 uuid），必须与登录 JWT 的 `identity_uuid` claim 一致：
 * 他人或不属于自己的 uuid 一律 `access_denied`，且在触达任何仓储 / 登录服务之前拒绝——
 * 不泄露该 uuid 是否真实存在，也不消耗一次性的 OAuth state。
 *
 * 回归保护：此前端点落在 `/v1/connectors` 通配 permitAll 内且被 JwtAuthenticationFilter 跳过，
 * 目标身份完全信任请求参数——任何人都能把自有社交账号绑到他人身份上并冒充登录。
 */
class ConnectorControllerOwnershipTest {

    private val loginService = org.mockito.Mockito.mock(SocialLoginService::class.java)
    private val identityService = org.mockito.Mockito.mock(net.uiam.connector.core.service.SocialIdentityService::class.java)
    private val spaceRepository = org.mockito.Mockito.mock(SpaceRepository::class.java)
    private val identityRepository = org.mockito.Mockito.mock(IdentityRepository::class.java)

    private val controller = ConnectorController().also {
        ReflectionTestUtils.setField(it, "loginService", loginService)
        ReflectionTestUtils.setField(it, "identityService", identityService)
        ReflectionTestUtils.setField(it, "spaceRepository", spaceRepository)
        ReflectionTestUtils.setField(it, "identityRepository", identityRepository)
    }

    @AfterEach
    fun cleanup() {
        SecurityContextHolder.clearContext()
    }

    /** 以携带给定 identity_uuid 的人类登录 JWT 建立认证上下文 */
    private fun loginAs(identityUuid: String?) {
        val builder = Jwt.withTokenValue("token").header("alg", "none").subject("alice")
        identityUuid?.let { builder.claim("identity_uuid", it) }
        SecurityContextHolder.getContext().authentication = JwtAuthenticationToken(builder.build())
    }

    private fun callback() = ConnectorCallbackReq(
        code = "own-social", redirectUri = "https://client.example/social", state = "state-1"
    )

    private fun assertAccessDenied(executable: () -> Unit) {
        val ex = assertThrows<ProblemException>(executable)
        assertEquals("access_denied", ex.code)
    }

    @Nested
    inner class 绑定 {

        @Test
        fun `目标是他人身份 - 拒绝且不触达任何协作者`() {
            loginAs("identity-self")

            assertAccessDenied { controller.bind("google", "space-uuid", "identity-other", callback()) }

            verifyNoInteractions(spaceRepository, identityRepository, loginService, identityService)
        }

        @Test
        fun `登录凭证未携带身份 - 拒绝`() {
            loginAs(null)

            assertAccessDenied { controller.bind("google", "space-uuid", "identity-self", callback()) }

            verifyNoInteractions(spaceRepository, identityRepository, loginService, identityService)
        }

        @Test
        fun `目标是本人身份 - 放行到绑定服务`() {
            loginAs("identity-self")
            `when`(spaceRepository.findSpaceByUuid("space-uuid")).thenReturn(SpaceEntity(id = 7L))
            `when`(identityRepository.findIdentityByUuid("identity-self")).thenReturn(IdentityEntity(id = 9L))
            `when`(
                loginService.handleBind(7L, 9L, "google", "own-social", "https://client.example/social", "state-1")
            ).thenReturn(SocialIdentityEntity(nickname = "Alice"))

            val resp = controller.bind("google", "space-uuid", "identity-self", callback())

            assertEquals(true, resp["bound"])
            assertEquals("Alice", resp["nickname"])
        }

        @Test
        fun `目标是本人但身份已不存在 - identity_not_found 而非 500`() {
            loginAs("identity-self")
            `when`(spaceRepository.findSpaceByUuid("space-uuid")).thenReturn(SpaceEntity(id = 7L))
            `when`(identityRepository.findIdentityByUuid("identity-self")).thenReturn(null)

            val ex = assertThrows<ProblemException> { controller.bind("google", "space-uuid", "identity-self", callback()) }

            assertEquals("identity_not_found", ex.code)
            verifyNoInteractions(loginService)
        }
    }

    @Nested
    inner class 解绑与列举 {

        @Test
        fun `解绑他人身份 - 拒绝`() {
            loginAs("identity-self")

            assertAccessDenied { controller.unbind("google", "identity-other") }

            verifyNoInteractions(identityRepository, identityService)
        }

        @Test
        fun `列举他人身份的社交绑定 - 拒绝`() {
            loginAs("identity-self")

            assertAccessDenied { controller.listIdentities("identity-other") }

            verifyNoInteractions(identityRepository, identityService)
        }

        @Test
        fun `本人解绑与列举 - 放行`() {
            loginAs("identity-self")
            `when`(identityRepository.findIdentityByUuid("identity-self")).thenReturn(IdentityEntity(id = 9L))
            `when`(identityService.listByUserId(9L))
                .thenReturn(listOf(SocialIdentityEntity(connectorType = "google", providerUserId = "own-social")))

            controller.unbind("google", "identity-self")
            val page = controller.listIdentities("identity-self")

            verify(identityService).unbind(9L, "google")
            assertTrue(page.data.any { it.providerUserId == "own-social" })
        }
    }
}
