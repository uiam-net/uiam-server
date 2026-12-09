package net.uiam.server.controller

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import net.uiam.authn.domain.entity.ApplicationKeyEntity
import net.uiam.authn.repository.ApplicationRepository
import net.uiam.core.domain.resp.TenantResp
import net.uiam.core.service.system.ITenantService
import net.uiam.server.service.SystemInitService
import tech.zhenbei.unilibs.rest.problem.ProblemException
import java.time.Instant

/**
 * cleanup-keys 端点错误契约（R18 统一错误出口收尾）：
 * - 系统租户缺失 → throwError(TENANT_NOT_FOUND)，problem+json `tenant_not_found`，
 *   不再 200 + `{"error":...}` 假成功体；
 * - 外层 try/catch 全兜底已移除：store 层非预期异常原样冒泡到统一出口（500 internal，不泄漏文案）；
 * - 单条密钥删除失败仍由内层 try/catch 吞掉继续（dev 工具尽力清理语义，保持不变）。
 */
class SystemInitControllerTest {

    private val systemInitService = mock(SystemInitService::class.java)
    private val tenantService = mock(ITenantService::class.java)
    private val applicationStore = mock(ApplicationRepository::class.java)

    private val controller = SystemInitController(systemInitService, tenantService, applicationStore)

    private fun key(id: Long) = ApplicationKeyEntity(
        id = id,
        kid = "kid-$id",
        privateKeyEncrypted = "enc",
        publicKey = "pub",
        algorithm = "RS256",
        useStatus = "active",
        priority = 0,
        keyType = "signing",
        rotationEnabled = 0,
        rotationPeriodDays = 0,
        activatedAt = Instant.now(),
        retiredAt = null,
        expiredAt = null,
    )

    @Test
    fun `missing system tenant fails tenant_not_found problem exception`() {
        `when`(tenantService.getTenantByCode("system")).thenReturn(null)

        val ex = assertThrows(ProblemException::class.java) {
            controller.cleanupApplicationKeys()
        }
        assertEquals("tenant_not_found", ex.code)
        assertEquals("系统租户不存在", ex.detail)
    }

    @Test
    fun `store failure propagates to unified exit instead of being swallowed`() {
        `when`(tenantService.getTenantByCode("system")).thenReturn(TenantResp(id = "t-uuid", internalId = 1L, code = "system"))
        `when`(applicationStore.listAllKeys()).thenThrow(IllegalStateException("store exploded"))

        assertThrows(IllegalStateException::class.java) {
            controller.cleanupApplicationKeys()
        }
    }

    @Test
    fun `happy path returns deletedCount and skips failed keys`() {
        `when`(tenantService.getTenantByCode("system")).thenReturn(TenantResp(id = "t-uuid", internalId = 1L, code = "system"))
        `when`(applicationStore.listAllKeys()).thenReturn(listOf(key(1L), key(2L)))
        // 第一条删除失败（内层 try/catch 继续清理其余键），第二条成功
        `when`(applicationStore.hardDeleteKey(1L)).thenThrow(IllegalStateException("row locked"))
        `when`(applicationStore.hardDeleteKey(2L)).thenReturn(1)

        val result = controller.cleanupApplicationKeys()

        assertEquals(1, result["deletedCount"])
    }
}
