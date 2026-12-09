package net.uiam.authn.controller.user

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.ArgumentMatchers.anyInt
import org.mockito.ArgumentMatchers.anyLong
import org.mockito.ArgumentMatchers.anyString
import org.mockito.Mockito
import org.mockito.Mockito.mock
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import net.uiam.authn.domain.entity.LoginAttemptEntity
import net.uiam.authn.repository.LoginAttemptRepository
import net.uiam.authn.support.CurrentUserHelper
import net.uiam.authn.support.UserCurrentContext
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.repository.MembershipRepository
import java.time.OffsetDateTime

/**
 * [UserLoginHistoryController] 单元测试。
 *
 * 控制器是薄读映射层，重点验证：
 * - 通过 ctx.membershipId 解析 username，并按 username+tenantId 委托仓库查询；
 * - 实体字段正确映射为 camelCase 响应；
 * - 会员缺失时返回空列表；
 * - limit 被限制在 [1, 100] 区间内。
 *
 * 风格参照 [UserOverviewControllerTest]：直接构造控制器 + 原生 Mockito。
 */
class UserLoginHistoryControllerTest {

    private val currentUserHelper: CurrentUserHelper = mock(CurrentUserHelper::class.java)
    private val membershipRepository: MembershipRepository = mock(MembershipRepository::class.java)
    private val loginAttemptRepository: LoginAttemptRepository = mock(LoginAttemptRepository::class.java)

    private val controller = UserLoginHistoryController(
        currentUserHelper = currentUserHelper,
        membershipRepository = membershipRepository,
        loginAttemptRepository = loginAttemptRepository,
    )

    private val ctx = UserCurrentContext(
        membershipId = 100L,
        identityId = 200L,
        tenantId = 10L,
        spaceId = 30L,
    )

    private fun stubContext(username: String?) {
        `when`(currentUserHelper.getCurrentUserContext()).thenReturn(ctx)
        `when`(membershipRepository.findMembershipById(100L))
            .thenReturn(MembershipEntity(id = 100L, username = username))
    }

    private fun attempt(
        success: Boolean = true,
        failureReason: String? = null,
        loginType: String = "PASSWORD",
    ): LoginAttemptEntity = LoginAttemptEntity(
        id = 1L,
        username = "alice",
        tenantId = 10L,
        loginType = loginType,
        success = success,
        failureReason = failureReason,
        ipAddress = "203.0.113.7",
        userAgent = "Mozilla/5.0",
        attemptTime = OffsetDateTime.parse("2026-07-01T10:15:30Z"),
        createdAt = OffsetDateTime.parse("2026-07-01T10:15:30Z"),
    )

    @Test
    fun `listHistory resolves username and maps login attempts to response`() {
        stubContext(username = "alice")
        `when`(loginAttemptRepository.listByUsername("alice", 10L, 20))
            .thenReturn(listOf(attempt(success = true), attempt(success = false, failureReason = "INVALID_CREDENTIALS")))

        val resp = controller.listHistory(limit = 20)

        assertEquals(2, resp.data.size)
        // 成功记录
        val ok = resp.data[0]
        assertEquals("203.0.113.7", ok.ipAddress)
        assertEquals("Mozilla/5.0", ok.userAgent)
        assertEquals("PASSWORD", ok.loginType)
        assertTrue(ok.success)
        assertEquals(null, ok.failureReason)
        assertEquals(OffsetDateTime.parse("2026-07-01T10:15:30Z"), ok.attemptTime)
        // 失败记录
        val fail = resp.data[1]
        assertEquals(false, fail.success)
        assertEquals("INVALID_CREDENTIALS", fail.failureReason)
    }

    @Test
    fun `listHistory returns empty list when membership has no username`() {
        stubContext(username = null)

        val resp = controller.listHistory(limit = 20)

        assertTrue(resp.data.isEmpty())
        // 不应再查仓库
        verify(loginAttemptRepository, Mockito.never())
            .listByUsername(anyString(), anyLong(), anyInt())
    }

    @Test
    fun `listHistory caps limit to allowed range`() {
        stubContext(username = "alice")
        `when`(loginAttemptRepository.listByUsername(anyString(), anyLong(), anyInt())).thenReturn(emptyList())

        controller.listHistory(limit = 500)

        // 超出上限应被钳制为 100
        verify(loginAttemptRepository).listByUsername("alice", 10L, 100)
    }
}
