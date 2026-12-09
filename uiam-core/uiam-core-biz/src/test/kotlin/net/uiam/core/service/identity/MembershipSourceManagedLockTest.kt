package net.uiam.core.service.identity

import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.Mockito.any
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.springframework.context.ApplicationEventPublisher
import net.uiam.core.bridge.ISourceManagedGuard
import net.uiam.core.bridge.SourceManagedGuard
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.enums.bridge.BridgeEntityType
import net.uiam.core.repository.AccountTransferRepository
import net.uiam.core.repository.IdentitySourceBindingRepository
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.repository.SpaceRepository
import net.uiam.core.repository.TenantRepository
import net.uiam.core.service.identity.impl.MembershipBaseServiceImpl
import net.uiam.core.service.space.ISpaceQuotaService
import tech.zhenbei.unilibs.rest.problem.ProblemException
import kotlin.test.AfterTest
import kotlin.test.assertEquals

/**
 * Membership 写路径的源端托管只读锁测试（legacy ERP sidecar bridge Task 3）。
 *
 * `MembershipBaseServiceImpl.update` / `delete` 在写库前必须经 [ISourceManagedGuard] 校验：
 * - 成员被身份源托管（erp_master）→ 抛 `source_managed_readonly`（409），不落库；
 * - 成员未被托管（claimed）→ 正常写库。
 *
 * 锁实现走真实 [SourceManagedGuard]（Mockito mock 绑定仓储），短路规则本身由
 * SourceManagedGuardTest 覆盖，这里钉的是服务层在正确位置以正确 id 调用守卫。
 *
 * @author UIAM Team
 * @since 1.0.0
 */
class MembershipSourceManagedLockTest {

    private val membershipRepository = mock(MembershipRepository::class.java)
    private val bindingRepository = mock(IdentitySourceBindingRepository::class.java)
    private val guard: ISourceManagedGuard = SourceManagedGuard(bindingRepository)

    private val service = MembershipBaseServiceImpl(
        membershipRepository = membershipRepository,
        accountTransferRepository = mock(AccountTransferRepository::class.java),
        identityInternalService = mock(IIdentityInternalService::class.java),
        tenantRepository = mock(TenantRepository::class.java),
        spaceRepository = mock(SpaceRepository::class.java),
        spaceQuotaService = mock(ISpaceQuotaService::class.java),
        eventPublisher = mock(ApplicationEventPublisher::class.java),
        sourceManagedGuard = guard,
    )

    @AfterTest
    fun cleanup() {
        RequestContext.clear()
    }

    // Mockito 5 any() 对非空 Kotlin 参数返回 null 会 NPE —— elvis 占位（同 RolePrivilegeEventPublishTest 裁定）
    private fun anyMembership(): MembershipEntity = any() ?: MembershipEntity()

    private fun member(id: Long) = MembershipEntity(
        id = id,
        uuid = "m-$id",
        tenantId = 200L,
        username = "alice",
        memberType = MembershipEntity.MEMBER_TYPE_STANDARD,
        status = MembershipEntity.STATUS_ACTIVE,
    )

    @Test
    fun `update of a source-managed member throws source_managed_readonly`() {
        RequestContext.setTenant(200L, "acme")
        `when`(membershipRepository.findMembershipById(10L)).thenReturn(member(10L))
        `when`(bindingRepository.findManagedInternalIds(200L, BridgeEntityType.USER, listOf(10L)))
            .thenReturn(setOf(10L))

        val ex = assertThrows<ProblemException> { service.update(10L) }

        assertEquals("source_managed_readonly", ex.code)
        verify(membershipRepository, never()).updateMembership(anyMembership())
    }

    @Test
    fun `delete of a source-managed member throws source_managed_readonly`() {
        RequestContext.setTenant(200L, "acme")
        `when`(membershipRepository.findMembershipById(10L)).thenReturn(member(10L))
        `when`(bindingRepository.findManagedInternalIds(200L, BridgeEntityType.USER, listOf(10L)))
            .thenReturn(setOf(10L))

        val ex = assertThrows<ProblemException> { service.delete(10L) }

        assertEquals("source_managed_readonly", ex.code)
        verify(membershipRepository, never()).updateMembership(anyMembership())
    }

    @Test
    fun `claimed member stays writable`() {
        RequestContext.setTenant(200L, "acme")
        `when`(membershipRepository.findMembershipById(10L)).thenReturn(member(10L))
        `when`(bindingRepository.findManagedInternalIds(200L, BridgeEntityType.USER, listOf(10L)))
            .thenReturn(emptySet())

        service.update(10L)

        verify(membershipRepository).updateMembership(anyMembership())
    }
}
