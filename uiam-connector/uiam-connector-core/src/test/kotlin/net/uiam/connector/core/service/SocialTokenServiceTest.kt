package net.uiam.connector.core.service

import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.Mockito.*
import net.uiam.authn.domain.resp.AuthTokenResp
import net.uiam.authn.service.ITokenService
import net.uiam.connector.core.api.SocialUserInfo
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.entity.SpaceEntity
import net.uiam.core.domain.entity.TenantEntity
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.repository.SpaceRepository
import net.uiam.core.repository.TenantRepository

class SocialTokenServiceTest {

    private val spaceRepository = mock(SpaceRepository::class.java)
    private val tenantRepository = mock(TenantRepository::class.java)
    private val membershipRepository = mock(MembershipRepository::class.java)
    private val tokenService = mock(ITokenService::class.java)

    private val service = SocialTokenService().apply {
        spaceRepository = this@SocialTokenServiceTest.spaceRepository
        tenantRepository = this@SocialTokenServiceTest.tenantRepository
        membershipRepository = this@SocialTokenServiceTest.membershipRepository
        tokenService = this@SocialTokenServiceTest.tokenService
    }

    @AfterEach
    fun cleanup() = RequestContext.clear()

    private fun space() = SpaceEntity(id = 5L, tenantId = 10L, code = "default", tier = "tenant", mode = "ciam")
    private fun tenant() = TenantEntity(id = 10L, code = "crm-40101", name = "CRM 40101")
    private fun membership(
        id: Long = 77L, spaceId: Long = 5L, tenantId: Long = 10L,
        status: Int = MembershipEntity.STATUS_ACTIVE,
    ) = MembershipEntity(id = id, tenantId = tenantId, spaceId = spaceId, username = "weapp-o1", identityId = 999L, status = status)

    @Test
    fun `resolveSession 只取空间所在租户的活跃 membership 且优先当前空间`() {
        `when`(spaceRepository.findSpaceById(5L)).thenReturn(space())
        `when`(membershipRepository.listMembershipsByIdentity(999L)).thenReturn(
            listOf(
                membership(id = 1L, spaceId = 6L),   // 同租户其他空间
                membership(id = 2L, spaceId = 5L),   // 当前空间
                membership(id = 3L, tenantId = 99L), // 其他租户
                membership(id = 4L, spaceId = 5L, status = MembershipEntity.STATUS_DISABLED),
            )
        )
        `when`(tenantRepository.findTenantById(10L)).thenReturn(tenant())

        val session = service.resolveSession(5L, 999L)

        assertEquals(2L, session.membership?.id)
        assertEquals("crm-40101", session.tenant?.code)
        assertEquals("ciam", session.space.mode)
    }

    @Test
    fun `租户内无 membership 时 session 的 membership 为 null 不抛错`() {
        `when`(spaceRepository.findSpaceById(5L)).thenReturn(space())
        `when`(membershipRepository.listMembershipsByIdentity(999L)).thenReturn(emptyList())
        `when`(tenantRepository.findTenantById(10L)).thenReturn(tenant())

        val session = service.resolveSession(5L, 999L)

        assertNull(session.membership)
    }

    @Test
    fun `issue 使用 login-client 并经 extraClaims 下发 openid unionid identity_uuid`() {
        val token = AuthTokenResp(accessToken = "at", expiresIn = 300L)
        `when`(
            tokenService.generateToken(
                anyLong(), anyString(), any(), any(), any(), any(), any(), any(),
            )
        ).thenReturn(token)

        val resp = service.issue(
            space(), tenant(), membership(),
            identityUuid = "id-uuid-1",
            socialUser = SocialUserInfo(providerUserId = "oX", unionId = "uX"),
        )

        assertSame(token, resp)
        @Suppress("UNCHECKED_CAST")
        val captor = ArgumentCaptor.forClass(Map::class.java) as ArgumentCaptor<Map<String, String>>
        verify(tokenService).generateToken(
            eq(77L), eq("weapp-o1") ?: "", eq("crm-40101"), eq(10L), eq("CRM 40101"),
            eq("crm-40101-login-client"), isNull(), captor.capture(),
        )
        val extra = captor.value
        assertEquals("oX", extra["openid"])
        assertEquals("uX", extra["unionid"])
        assertEquals("id-uuid-1", extra["identity_uuid"])
    }
}
