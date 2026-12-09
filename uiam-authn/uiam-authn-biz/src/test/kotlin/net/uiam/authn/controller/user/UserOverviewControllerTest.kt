package net.uiam.authn.controller.user

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import net.uiam.authn.domain.resp.CredentialResp
import net.uiam.authn.repository.CredentialRepository
import net.uiam.authn.service.AppVisibilityService
import net.uiam.authn.service.ICredentialBaseService
import net.uiam.authn.service.ISessionManagementService
import net.uiam.authn.support.CurrentUserHelper
import net.uiam.authn.support.UserCurrentContext

/**
 * [UserOverviewController] 单元测试。
 *
 * 控制器是薄聚合层，重点验证：
 * - appCount 来自可见性算法的集合大小；
 * - 三个安全字段正确委托到对应 Service（密码凭证 / MFA 计数 / 会话计数）。
 *
 * 风格参照 [UserApplicationControllerTest]：直接构造控制器 + 原生 Mockito。
 */
class UserOverviewControllerTest {

    private val currentUserHelper: CurrentUserHelper = mock(CurrentUserHelper::class.java)
    private val appVisibilityService: AppVisibilityService = mock(AppVisibilityService::class.java)
    private val credentialBaseService: ICredentialBaseService = mock(ICredentialBaseService::class.java)
    private val credentialStore: CredentialRepository = mock(CredentialRepository::class.java)
    private val sessionManagementService: ISessionManagementService = mock(ISessionManagementService::class.java)

    private val controller = UserOverviewController(
        currentUserHelper = currentUserHelper,
        appVisibilityService = appVisibilityService,
        credentialBaseService = credentialBaseService,
        credentialStore = credentialStore,
        sessionManagementService = sessionManagementService,
    )

    private val ctx = UserCurrentContext(
        membershipId = 100L,
        identityId = 200L,
        tenantId = 10L,
        spaceId = 30L,
    )

    private fun stubContext() {
        `when`(currentUserHelper.getCurrentUserContext()).thenReturn(ctx)
    }

    private fun credentialResp(): CredentialResp = CredentialResp(
        id = "cred-1",
        membershipId = "100",
        tenantId = "10",
        scopeType = "TENANT",
        credentialType = "PASSWORD",
        identifier = "user-100",
        isPrimary = true,
        expiresAt = null,
        lastUsedAt = null,
        status = 1,
        createdAt = null,
        updatedAt = null,
    )

    @Test
    fun `getOverview aggregates appCount from visibility and security from services`() {
        stubContext()
        `when`(appVisibilityService.listVisibleAppIds(ctx)).thenReturn(setOf(1L, 2L, 3L))
        `when`(credentialBaseService.getByMembershipId(100L, "PASSWORD"))
            .thenReturn(credentialResp())
        `when`(credentialStore.countActiveMfaByMembershipId(100L)).thenReturn(2L)
        `when`(sessionManagementService.getSessionCount(100L)).thenReturn(4L)

        val resp = controller.getOverview()

        assertEquals(3, resp.appCount)
        assertTrue(resp.security.passwordSet)
        assertTrue(resp.security.mfaEnabled)
        assertEquals(4, resp.security.activeSessionCount)
    }

    @Test
    fun `getOverview reports false password and mfa when none present`() {
        stubContext()
        `when`(appVisibilityService.listVisibleAppIds(ctx)).thenReturn(emptySet())
        `when`(credentialBaseService.getByMembershipId(100L, "PASSWORD")).thenReturn(null)
        `when`(credentialStore.countActiveMfaByMembershipId(100L)).thenReturn(0L)
        `when`(sessionManagementService.getSessionCount(100L)).thenReturn(1L)

        val resp = controller.getOverview()

        assertEquals(0, resp.appCount)
        assertFalse(resp.security.passwordSet)
        assertFalse(resp.security.mfaEnabled)
        assertEquals(1, resp.security.activeSessionCount)
    }

    @Test
    fun `getOverview delegates to services using the membershipId from context`() {
        stubContext()
        `when`(appVisibilityService.listVisibleAppIds(ctx)).thenReturn(emptySet())
        `when`(credentialBaseService.getByMembershipId(100L, "PASSWORD")).thenReturn(null)
        `when`(credentialStore.countActiveMfaByMembershipId(100L)).thenReturn(0L)
        `when`(sessionManagementService.getSessionCount(100L)).thenReturn(0L)

        controller.getOverview()

        // 三个安全检查都应以 ctx.membershipId 作为入参委托
        verify(credentialBaseService).getByMembershipId(100L, "PASSWORD")
        verify(credentialStore).countActiveMfaByMembershipId(100L)
        verify(sessionManagementService).getSessionCount(100L)
    }
}
