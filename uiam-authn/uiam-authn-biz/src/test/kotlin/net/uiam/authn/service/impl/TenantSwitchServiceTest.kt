package net.uiam.authn.service.impl

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.ArgumentCaptor
import org.mockito.Mockito.any
import org.mockito.Mockito.eq
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.springframework.mock.env.MockEnvironment
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.jwt.JwtDecoder
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType
import net.uiam.authn.service.ITokenBlacklistService
import net.uiam.authn.service.ITokenService
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.entity.TenantEntity
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.repository.TenantRepository
import java.time.Instant

/**
 * 会话内切换企业（integration-scenarios 004）：
 * 先校验后作废——目标租户无成员关系时原 token 不受影响；
 * 换发后旧 access jti 拉黑 + 授权记录 invalidated（refresh 掐断）。
 */
class TenantSwitchServiceTest {

    private val jwtDecoder = mock(JwtDecoder::class.java)
    private val tokenService = mock(ITokenService::class.java)
    private val tokenBlacklistService = mock(ITokenBlacklistService::class.java)
    private val authorizationService = mock(OAuth2AuthorizationService::class.java)
    private val membershipRepository = mock(MembershipRepository::class.java)
    private val tenantRepository = mock(TenantRepository::class.java)
    private val identityInternalService = mock(net.uiam.core.service.identity.IIdentityInternalService::class.java)

    private lateinit var service: TenantSwitchService

    @BeforeEach
    fun setUp() {
        service = TenantSwitchService(
            jwtDecoder = jwtDecoder,
            tokenService = tokenService,
            tokenBlacklistService = tokenBlacklistService,
            authorizationService = authorizationService,
            membershipRepository = membershipRepository,
            tenantRepository = tenantRepository,
            identityInternalService = identityInternalService
        )
    }

    private fun jwt(membershipId: Long = 11L, clientId: String = "console-app"): Jwt =
        Jwt.withTokenValue("current-token")
            .header("alg", "RS256")
            .claim("jti", "jti-current")
            .subject("alice")
            .claim("membership_id", membershipId)
            .claim("user_id", membershipId)
            .claim("tenant_id", 100L)
            .claim("client_id", clientId)
            .expiresAt(Instant.now().plusSeconds(1800))
            .build()

    private fun membership(id: Long, tenantId: Long, identityId: Long? = 500L, status: Int = 1) =
        MembershipEntity(
            id = id, uuid = "m-$id", tenantId = tenantId, username = "alice",
            displayName = "Alice", status = status, identityId = identityId
        )

    private fun tenant(id: Long, code: String, status: Int = 1) = TenantEntity().apply {
        this.id = id
        this.code = code
        this.name = "Tenant $code"
        this.status = status
    }

    private fun stubHappyPath() {
        `when`(jwtDecoder.decode("current-token")).thenReturn(jwt())
        `when`(tenantRepository.findTenantByCode("b-corp")).thenReturn(tenant(200L, "b-corp"))
        `when`(membershipRepository.findMembershipById(11L)).thenReturn(membership(11L, 100L))
        `when`(membershipRepository.listMembershipsByIdentity(500L))
            .thenReturn(listOf(membership(11L, 100L), membership(22L, 200L)))
        `when`(
            authorizationService.findByToken(
                any(String::class.java) ?: "",
                any(OAuth2TokenType::class.java) ?: OAuth2TokenType.ACCESS_TOKEN
            )
        ).thenReturn(null)
        `when`(
            tokenService.generateToken(
                any(Long::class.java) ?: 0L, any(String::class.java) ?: "", any(String::class.java) ?: "",
                any(Long::class.java) ?: 0L, any(String::class.java) ?: "", any(String::class.java) ?: "",
                any(), any()
            )
        ).thenReturn(
            net.uiam.authn.domain.resp.AuthTokenResp(
                accessToken = "new-token", tokenType = "Bearer",
                expiresIn = 3600, refreshToken = "new-refresh"
            )
        )
    }

    @Test
    fun `switch re-issues token bound to target tenant and revokes old session`() {
        stubHappyPath()

        val result = service.switchTenant("current-token", "b-corp")

        // 新 token 绑定目标租户的 membership（22）与租户
        val captor = ArgumentCaptor.forClass(Long::class.java)
        verify(tokenService).generateToken(
            captor.capture() ?: 0L, any(String::class.java) ?: "", eq("b-corp") ?: "",
            eq(200L) ?: 0L, any(String::class.java) ?: "", any(String::class.java) ?: "", any(), any()
        )
        assertEquals(22L, captor.value, "新 token 的 userId 必须是目标租户 membership id")
        assertEquals("b-corp", result.tenant.code)
        assertEquals(22L, result.membership.id)

        // 旧 access jti 拉黑（剩余 TTL）
        verify(tokenBlacklistService).blacklistOnLogout(eq("jti-current") ?: "", any(java.time.Duration::class.java))
    }

    @Test
    fun `switch to tenant without membership keeps old token intact`() {
        // 先校验后作废：无成员关系时不得拉黑/换发
        `when`(jwtDecoder.decode("current-token")).thenReturn(jwt())
        `when`(tenantRepository.findTenantByCode("b-corp")).thenReturn(tenant(200L, "b-corp"))
        `when`(membershipRepository.findMembershipById(11L)).thenReturn(membership(11L, 100L))
        `when`(membershipRepository.listMembershipsByIdentity(500L))
            .thenReturn(listOf(membership(11L, 100L))) // 目标租户无成员关系

        val ex = assertThrows<RuntimeException> { service.switchTenant("current-token", "b-corp") }
        assertTrue(ex.message!!.contains("成员关系"), "错误需说明无成员关系: ${ex.message}")

        verify(tokenBlacklistService, never())
            .blacklistOnLogout(any(String::class.java) ?: "", any(java.time.Duration::class.java))
        verify(tokenService, never()).generateToken(
            any(Long::class.java) ?: 0L, any(String::class.java) ?: "", any(String::class.java) ?: "",
            any(Long::class.java) ?: 0L, any(String::class.java) ?: "", any(String::class.java) ?: "", any(), any()
        )
    }

    @Test
    fun `switch with invalid current token is rejected before any lookup`() {
        `when`(jwtDecoder.decode("bad")).thenThrow(
            org.springframework.security.oauth2.jwt.BadJwtException("expired")
        )

        assertThrows<RuntimeException> { service.switchTenant("bad", "b-corp") }

        verify(tenantRepository, never()).findTenantByCode(any(String::class.java) ?: "")
        verify(tokenService, never()).generateToken(
            any(Long::class.java) ?: 0L, any(String::class.java) ?: "", any(String::class.java) ?: "",
            any(Long::class.java) ?: 0L, any(String::class.java) ?: "", any(String::class.java) ?: "", any(), any()
        )
    }

    @Test
    fun `switch to disabled or unknown tenant is rejected`() {
        `when`(jwtDecoder.decode("current-token")).thenReturn(jwt())
        `when`(tenantRepository.findTenantByCode("dead-corp")).thenReturn(tenant(300L, "dead-corp", status = 0))

        val ex = assertThrows<RuntimeException> { service.switchTenant("current-token", "dead-corp") }
        assertTrue(ex.message!!.contains("停用"), "停用租户拒绝: ${ex.message}")

        assertThrows<RuntimeException> { service.switchTenant("current-token", "ghost") }
    }

    @Test
    fun `username fallback matches target membership when identity id missing`() {
        `when`(jwtDecoder.decode("current-token")).thenReturn(jwt())
        `when`(tenantRepository.findTenantByCode("b-corp")).thenReturn(tenant(200L, "b-corp"))
        // 当前成员 identityId 缺失（历史数据）
        `when`(membershipRepository.findMembershipById(11L)).thenReturn(membership(11L, 100L, identityId = null))
        `when`(membershipRepository.findMembershipByTenantAndUsername(200L, "alice"))
            .thenReturn(membership(22L, 200L))

        `when`(
            authorizationService.findByToken(
                any(String::class.java) ?: "",
                any(OAuth2TokenType::class.java) ?: OAuth2TokenType.ACCESS_TOKEN
            )
        ).thenReturn(null)
        `when`(
            tokenService.generateToken(
                any(Long::class.java) ?: 0L, any(String::class.java) ?: "", any(String::class.java) ?: "",
                any(Long::class.java) ?: 0L, any(String::class.java) ?: "", any(String::class.java) ?: "", any(), any()
            )
        ).thenReturn(
            net.uiam.authn.domain.resp.AuthTokenResp(accessToken = "t", tokenType = "Bearer", expiresIn = 1)
        )

        val result = service.switchTenant("current-token", "b-corp")

        assertEquals(22L, result.membership.id, "identityId 缺失时按用户名兜底匹配")
    }
}
