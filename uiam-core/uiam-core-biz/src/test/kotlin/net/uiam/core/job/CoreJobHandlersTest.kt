package net.uiam.core.job

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import net.uiam.core.repository.TenantRepository
import net.uiam.core.service.identity.IMembershipInternalService
import net.uiam.core.service.system.ITenantService

/**
 * 迁移后的平台任务 handler 单测（原 boot scheduled/ 包测试等价重写）：
 * 到期租户逐个停用、单租户失败不中断、扫描失败安全返回。
 */
class CoreJobHandlersTest {

    private val tenantRepository = Mockito.mock(TenantRepository::class.java)
    private val tenantService = Mockito.mock(ITenantService::class.java)
    private val membershipInternalService = Mockito.mock(IMembershipInternalService::class.java)

    // Mockito 5 空匹配器兜底（非空参数需占位值）
    private fun anyInstant(): java.time.OffsetDateTime = Mockito.any() ?: java.time.OffsetDateTime.now()

    private val tenantHandler = TenantExpirationJobHandler(tenantRepository, tenantService)
    private val memberHandler = ExternalMemberExpirationJobHandler(membershipInternalService)

    @Test
    fun `到期租户逐个停用并返回摘要`() {
        Mockito.`when`(tenantRepository.findExpiredActiveTenantIds(anyInstant())).thenReturn(listOf(1L, 2L, 3L))
        Mockito.`when`(tenantService.updateTenantStatus(Mockito.eq(2L), Mockito.anyInt()))
            .thenThrow(RuntimeException("db down"))

        val result = tenantHandler.execute(null)

        assertEquals("suspended=2/3", result)
        Mockito.verify(tenantService).updateTenantStatus(1L, 0)
        Mockito.verify(tenantService).updateTenantStatus(3L, 0)
    }

    @Test
    fun `无到期租户零停用`() {
        Mockito.`when`(tenantRepository.findExpiredActiveTenantIds(anyInstant())).thenReturn(emptyList())
        assertEquals("suspended=0", tenantHandler.execute(null))
    }

    @Test
    fun `扫描异常不外抛返回 error 摘要`() {
        Mockito.`when`(tenantRepository.findExpiredActiveTenantIds(anyInstant())).thenThrow(RuntimeException("boom"))
        assertEquals("error=scan-failed", tenantHandler.execute(null))
    }

    @Test
    fun `外包成员到期禁用委托 internal service`() {
        Mockito.`when`(membershipInternalService.disableExpiredExternalMembers()).thenReturn(listOf(7L, 8L))
        assertEquals("disabled=2", memberHandler.execute(null))
    }
}
