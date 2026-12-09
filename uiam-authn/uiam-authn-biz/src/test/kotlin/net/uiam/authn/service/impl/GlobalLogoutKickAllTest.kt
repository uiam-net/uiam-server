package net.uiam.authn.service.impl

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.Mockito.any
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.springframework.security.oauth2.jwt.JwtDecoder
import net.uiam.protocol.oidc.service.IActiveTokenService
import net.uiam.authn.service.ISubjectTokenRevocationService
import net.uiam.authn.service.ITokenBlacklistService
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.repository.MembershipRepository

/**
 * 全端登出踢出（integration-scenarios 007）：
 * revokeAllUserTokens / revokeTokensOnPasswordChange 必须杀 token 本体
 * （主体级撤销：jti 拉黑 + 按 principal 删授权记录），只清活跃桶索引对 JWT 无强制力。
 */
class GlobalLogoutKickAllTest {

    private val jwtDecoder = mock(JwtDecoder::class.java)
    private val tokenBlacklistService = mock(ITokenBlacklistService::class.java)
    private val activeTokenService = mock(IActiveTokenService::class.java)
    private val subjectRevocation = mock(ISubjectTokenRevocationService::class.java)
    private val membershipRepository = mock(MembershipRepository::class.java)

    private lateinit var service: TokenRevocationServiceImpl

    @BeforeEach
    fun setUp() {
        service = TokenRevocationServiceImpl(
            jwtDecoder = jwtDecoder,
            tokenBlacklistService = tokenBlacklistService,
            activeTokenService = activeTokenService,
            authorizationService = null,
            subjectTokenRevocationService = subjectRevocation,
            membershipRepository = membershipRepository
        )
    }

    private fun membership(id: Long = 42L) = MembershipEntity(
        id = id, uuid = "m-uuid-42", tenantId = 100L, username = "alice", status = 1
    )

    @Test
    fun `revokeAllUserTokens kicks via subject revocation and clears bucket`() {
        `when`(membershipRepository.findMembershipById(42L)).thenReturn(membership())
        `when`(subjectRevocation.revokeMembershipTokens(any(Long::class.java) ?: 0L, any(Long::class.java) ?: 0L, any(), any()))
            .thenReturn(3)

        val resp = service.revokeAllUserTokens(42L)

        assertTrue(resp.success)
        // 主体级撤销按 membership 上下文调用（tenantId/username 供 principal 删除与事件）
        verify(subjectRevocation).revokeMembershipTokens(
            eq(100L), eq(42L), eq("alice"), eq("m-uuid-42")
        )
        // 活跃桶索引兜底清理
        verify(activeTokenService).clearAllTokens(eq(42L))
    }

    @Test
    fun `password change uses same full-kick path`() {
        `when`(membershipRepository.findMembershipById(42L)).thenReturn(membership())
        `when`(subjectRevocation.revokeMembershipTokens(any(Long::class.java) ?: 0L, any(Long::class.java) ?: 0L, any(), any()))
            .thenReturn(2)

        val resp = service.revokeTokensOnPasswordChange(42L)

        assertTrue(resp.success)
        assertTrue(resp.message!!.contains("密码"), "改密语义回显")
        verify(subjectRevocation).revokeMembershipTokens(any(Long::class.java) ?: 0L, eq(42L) ?: 0L, any(), any())
        verify(activeTokenService).clearAllTokens(eq(42L))
    }

    @Test
    fun `missing revocation service degrades to bucket cleanup only`() {
        val bare = TokenRevocationServiceImpl(
            jwtDecoder = jwtDecoder,
            tokenBlacklistService = tokenBlacklistService,
            activeTokenService = activeTokenService,
            authorizationService = null,
            subjectTokenRevocationService = null,
            membershipRepository = membershipRepository
        )

        val resp = bare.revokeAllUserTokens(42L)

        assertTrue(resp.success, "裁剪部署下降级不失败")
        verify(activeTokenService).clearAllTokens(eq(42L))
        verify(subjectRevocation, never()).revokeMembershipTokens(any(Long::class.java) ?: 0L, any(Long::class.java) ?: 0L, any(), any())
    }

    @Test
    fun `revocation failure still clears bucket and reports success of cleanup`() {
        `when`(membershipRepository.findMembershipById(42L)).thenReturn(membership())
        `when`(subjectRevocation.revokeMembershipTokens(any(Long::class.java) ?: 0L, any(Long::class.java) ?: 0L, any(), any()))
            .thenThrow(RuntimeException("db down"))

        val resp = service.revokeAllUserTokens(42L)

        assertTrue(resp.success, "踢出部分失败不整体失败（桶清理已完成）")
        verify(activeTokenService).clearAllTokens(eq(42L))
    }

    private fun eq(value: Long): Long = org.mockito.Mockito.eq(value) ?: value
    private fun eq(value: String): String = org.mockito.Mockito.eq(value) ?: value
    private fun eq(value: Int): Int = org.mockito.Mockito.eq(value) ?: value
}
