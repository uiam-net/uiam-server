package net.uiam.authn.controller

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import net.uiam.authn.domain.resp.MfaFactorResp
import net.uiam.authn.repository.CredentialRepository
import net.uiam.authn.service.ICredentialBaseService
import net.uiam.authn.service.IMfaService
import net.uiam.core.context.RequestContext
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.service.user.ISpaceService
import net.uiam.core.service.system.ITenantBaseService
import java.time.OffsetDateTime

/**
 * [ProfileController.listMfaFactors] 单元测试（U1 user-app completion Task 2）。
 *
 * 控制器是薄层：取当前用户 id → 委托 [IMfaService.listFactors] → 透传；
 * 路由为 `GET /v1/user/profile/mfa/factors`。
 */
class ProfileControllerMfaFactorsTest {

    private val membershipRepository = mock(MembershipRepository::class.java)
    private val credentialBaseService = mock(ICredentialBaseService::class.java)
    private val credentialStore = mock(CredentialRepository::class.java)
    private val tenantService = mock(ITenantBaseService::class.java)
    private val spaceService = mock(ISpaceService::class.java)
    private val mfaService = mock(IMfaService::class.java)

    private val controller = ProfileController(
        membershipRepository = membershipRepository,
        credentialBaseService = credentialBaseService,
        credentialStore = credentialStore,
        tenantService = tenantService,
        spaceService = spaceService,
        mfaService = mfaService,
    )

    @AfterEach
    fun tearDown() {
        RequestContext.clear()
    }

    @Test
    fun `listMfaFactors delegates to mfa service for current user`() {
        RequestContext.setUserId(42L)
        val expected = listOf(
            MfaFactorResp(
                credentialId = "mfa-uuid-7",
                type = "TOTP",
                createdAt = OffsetDateTime.parse("2026-09-01T00:00:00Z"),
                lastUsedAt = OffsetDateTime.parse("2026-09-08T12:00:00Z"),
            )
        )
        `when`(mfaService.listFactors(42L)).thenReturn(expected)

        val factors = controller.listMfaFactors()

        assertEquals(expected, factors.data)
        verify(mfaService).listFactors(42L)
    }

    @Test
    fun `listMfaFactors returns empty list when nothing enrolled`() {
        RequestContext.setUserId(42L)
        `when`(mfaService.listFactors(42L)).thenReturn(emptyList())

        assertEquals(emptyList<MfaFactorResp>(), controller.listMfaFactors().data)
    }
}
