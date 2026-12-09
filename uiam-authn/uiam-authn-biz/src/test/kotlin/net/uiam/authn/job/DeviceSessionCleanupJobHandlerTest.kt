package net.uiam.authn.job

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import net.uiam.authn.service.IDeviceManagementService

/**
 * 空闲设备清理 handler 单测：param 覆盖保留天数、非法 param 回默认值。
 */
class DeviceSessionCleanupJobHandlerTest {

    private val deviceManagementService = Mockito.mock(IDeviceManagementService::class.java)

    @Test
    fun `无 param 用部署默认保留天数`() {
        Mockito.`when`(deviceManagementService.cleanupIdleDevices(180L)).thenReturn(5)
        assertEquals("revoked=5 retention=180d", DeviceSessionCleanupJobHandler(deviceManagementService, 180).execute(null))
    }

    @Test
    fun `param 覆盖保留天数`() {
        Mockito.`when`(deviceManagementService.cleanupIdleDevices(30L)).thenReturn(2)
        assertEquals("revoked=2 retention=30d", DeviceSessionCleanupJobHandler(deviceManagementService, 180).execute("30"))
    }

    @Test
    fun `非法 param 回默认值`() {
        Mockito.`when`(deviceManagementService.cleanupIdleDevices(180L)).thenReturn(0)
        assertEquals("revoked=0 retention=180d", DeviceSessionCleanupJobHandler(deviceManagementService, 180).execute("abc"))
    }
}
