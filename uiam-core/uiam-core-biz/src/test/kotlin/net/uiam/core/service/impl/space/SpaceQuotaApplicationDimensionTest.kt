package net.uiam.core.service.impl.space

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import net.uiam.authn.service.IApplicationService
import net.uiam.core.domain.entity.TenantConfigEntity
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.repository.SpaceRepository
import net.uiam.core.repository.TenantConfigRepository
import net.uiam.core.repository.TenantRepository

/**
 * 配额的应用维度（integration-scenarios 029）：
 * KV 键 quota.max_applications（默认 10，-1 无限制），计数排除软删应用。
 * 接在既有 SpaceQuotaServiceImpl 框架上，不引入新机制。
 */
class SpaceQuotaApplicationDimensionTest {

    private val spaceRepository = mock(SpaceRepository::class.java)
    private val membershipRepository = mock(MembershipRepository::class.java)
    private val tenantConfigRepository = mock(TenantConfigRepository::class.java)
    private val tenantRepository = mock(TenantRepository::class.java)
    private val applicationService = mock(IApplicationService::class.java)

    private lateinit var service: SpaceQuotaServiceImpl

    @BeforeEach
    fun setUp() {
        service = SpaceQuotaServiceImpl(
            spaceRepository = spaceRepository,
            membershipRepository = membershipRepository,
            tenantConfigRepository = tenantConfigRepository,
            tenantRepository = tenantRepository,
            applicationService = applicationService
        )
        `when`(spaceRepository.countSpacesByTenant(10L)).thenReturn(0)
        `when`(membershipRepository.countActiveMembershipsByTenant(10L)).thenReturn(0)
        `when`(tenantConfigRepository.findTenantConfig(10L, "quota.max_users")).thenReturn(null)
        `when`(tenantConfigRepository.findTenantConfig(10L, "quota.max_spaces")).thenReturn(null)
        `when`(tenantConfigRepository.findTenantConfig(10L, "quota.max_applications")).thenReturn(null)
    }

    private fun config(value: String): TenantConfigEntity = TenantConfigEntity().apply { this.configValue = value }

    @Test
    fun `default limit is 10 when kv missing`() {
        `when`(applicationService.countActiveApplicationsByTenant(10L)).thenReturn(3)
        assertEquals(10, service.getMaxApplications(10L))
        assertTrue(service.canCreateApplication(10L))
    }

    @Test
    fun `kv override limits applications and usage reflects it`() {
        `when`(tenantConfigRepository.findTenantConfig(10L, "quota.max_applications")).thenReturn(config("2"))
        `when`(applicationService.countActiveApplicationsByTenant(10L)).thenReturn(2)

        assertFalse(service.canCreateApplication(10L), "已到上限（2/2）")
        val usage = service.getQuotaUsage(10L)
        assertEquals(2, usage.applicationCount)
        assertEquals(2, usage.maxApplications)
        assertFalse(usage.canCreateApplication)
    }

    @Test
    fun `unlimited flag always allows`() {
        `when`(tenantConfigRepository.findTenantConfig(10L, "quota.max_applications")).thenReturn(config("-1"))
        `when`(applicationService.countActiveApplicationsByTenant(10L)).thenReturn(999)

        assertTrue(service.canCreateApplication(10L), "-1 = 不限制")
        assertTrue(service.getQuotaUsage(10L).canCreateApplication)
    }

    @Test
    fun `count is delegated to application service which excludes soft deleted`() {
        // 软删排除语义在仓储实现（deleted_at IS NULL），此处锁定委托链路不被断开
        `when`(applicationService.countActiveApplicationsByTenant(10L)).thenReturn(1)
        assertTrue(service.canCreateApplication(10L))
        verifyCall()
    }

    private fun verifyCall() {
        org.mockito.Mockito.verify(applicationService).countActiveApplicationsByTenant(10L)
    }
}
