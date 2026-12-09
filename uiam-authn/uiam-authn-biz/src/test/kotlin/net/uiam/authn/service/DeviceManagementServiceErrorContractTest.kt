package net.uiam.authn.service

import org.jooq.DSLContext
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import net.uiam.authn.service.impl.DeviceManagementServiceImpl
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * 设备吊销类端点错误契约（R18 统一错误出口收尾）：
 * revokeDevice / revokeAllDevices / revokeDevicesByType 未实现的能力不再抛
 * `NotImplementedError`（Error 不走统一出口的 Exception 兜底，落成容器错误页），
 * 改为 throwError(NOT_IMPLEMENTED) → problem+json `not_implemented`（501）。
 * 调用方 DevicePolicyController 管理员可达，契约必须可消费。
 */
class DeviceManagementServiceErrorContractTest {

    private val service = DeviceManagementServiceImpl(mock(DSLContext::class.java))

    @Test
    fun `revokeDevice is not implemented and exits as not_implemented problem`() {
        val ex = assertThrows(ProblemException::class.java) {
            service.revokeDevice(userId = 1L, deviceId = "dev-1", reason = "管理员吊销")
        }
        assertEquals("not_implemented", ex.code)
    }

    @Test
    fun `revokeAllDevices is not implemented and exits as not_implemented problem`() {
        val ex = assertThrows(ProblemException::class.java) {
            service.revokeAllDevices(userId = 1L, reason = "管理员吊销")
        }
        assertEquals("not_implemented", ex.code)
    }

    @Test
    fun `revokeDevicesByType is not implemented and exits as not_implemented problem`() {
        val ex = assertThrows(ProblemException::class.java) {
            service.revokeDevicesByType(userId = 1L, deviceType = "web", reason = "管理员吊销")
        }
        assertEquals("not_implemented", ex.code)
    }
}
