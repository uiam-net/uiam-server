package net.uiam.core.service.identity

import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import org.mockito.Mockito.*
import org.springframework.context.ApplicationEventPublisher
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.repository.AccountTransferRepository
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.repository.SpaceRepository
import net.uiam.core.repository.TenantRepository
import net.uiam.core.service.identity.impl.MembershipBaseServiceImpl
import net.uiam.core.service.space.ISpaceQuotaService

/**
 * createWithIdentity（P1 ciam 首登开户）：复用传入 identity，不得新建 identity。
 */
class MembershipBaseServiceImplCreateWithIdentityTest {

    private val membershipRepository = mock(MembershipRepository::class.java)
    private val identityInternalService = mock(IIdentityInternalService::class.java)
    private val tenantRepository = mock(TenantRepository::class.java)
    private val spaceQuotaService = mock(ISpaceQuotaService::class.java)

    private val service = MembershipBaseServiceImpl(
        membershipRepository = membershipRepository,
        accountTransferRepository = mock(AccountTransferRepository::class.java),
        identityInternalService = identityInternalService,
        tenantRepository = tenantRepository,
        spaceRepository = mock(SpaceRepository::class.java),
        spaceQuotaService = spaceQuotaService,
        eventPublisher = mock(ApplicationEventPublisher::class.java),
    )

    @Test
    fun `createWithIdentity 复用传入 identity 不新建 identity`() {
        `when`(spaceQuotaService.canCreateUser(10L, 5L)).thenReturn(true)
        `when`(membershipRepository.findMembershipByTenantAndUsername(10L, "weapp-oX-1")).thenReturn(null)
        `when`(tenantRepository.findTenantById(10L)).thenReturn(null)

        val membership = service.createWithIdentity(
            tenantId = 10L, spaceId = 5L, username = "weapp-oX-1",
            identityId = 999L, memberType = "member", externalId = "oX-1",
        )

        // createWithIdentity 返回的即被插入的实体（同一实例），直接断言字段
        verify(membershipRepository).insertMembership(membership)
        assertEquals(999L, membership.identityId)
        assertEquals("member", membership.memberType)
        assertEquals("oX-1", membership.externalId)
        assertEquals(10L, membership.tenantId)
        assertEquals(5L, membership.spaceId)
        assertEquals(MembershipEntity.STATUS_ACTIVE, membership.status)
        verify(identityInternalService, never()).getOrCreate(anyLong(), any(), any(), any(), any())
    }
}
