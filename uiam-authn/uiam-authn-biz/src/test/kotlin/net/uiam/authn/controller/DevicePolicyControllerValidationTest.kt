package net.uiam.authn.controller

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.DisplayName
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.Mockito.mock
import net.uiam.authn.controller.tenant.DevicePolicyController
import net.uiam.authn.domain.req.DevicePolicyUpdateReq
import net.uiam.core.context.RequestContext
import net.uiam.core.service.identity.IMembershipBaseService
import net.uiam.core.service.system.ITenantBaseService
import net.uiam.authn.service.IDeviceManagementService
import tech.zhenbei.unilibs.rest.problem.ProblemException
import kotlin.test.assertEquals

/**
 * [DevicePolicyController] 请求字段校验契约（R18 控制器裸异常换接）。
 *
 * 请求字段的语义校验失败（无效设备类型 / 数值边界 / 无效踢出策略）→
 * `validation_error`（400 problem+json）。回归保护：此前抛裸 IllegalArgumentException，
 * 统一错误出口无映射，落入 500 `internal`。
 */
@DisplayName("DevicePolicyController - 请求字段校验")
class DevicePolicyControllerValidationTest {

    private val controller = DevicePolicyController(
        deviceManagementService = mock(IDeviceManagementService::class.java),
        membershipBaseService = mock(IMembershipBaseService::class.java),
        tenantBaseService = mock(ITenantBaseService::class.java)
    )

    @BeforeEach
    fun loginAsTenant() {
        RequestContext.setTenantId(TENANT_ID)
    }

    @AfterEach
    fun cleanup() {
        RequestContext.clear()
    }

    @Test
    fun `详情查询在设备类型非法时以 validation_error 拒绝`() {
        val ex = assertThrows<ProblemException> { controller.getDevicePolicy("tv", tenantId = null) }
        assertEquals("validation_error", ex.code)
    }

    @Test
    fun `更新在最大并发数小于-1时以 validation_error 拒绝`() {
        val ex = assertThrows<ProblemException> {
            controller.updateDevicePolicy(
                deviceType = "web",
                tenantId = null,
                request = req(maxConcurrent = -2)
            )
        }
        assertEquals("validation_error", ex.code)
    }

    @Test
    fun `更新在踢出策略非法时以 validation_error 拒绝`() {
        val ex = assertThrows<ProblemException> {
            controller.updateDevicePolicy(
                deviceType = "web",
                tenantId = null,
                request = req(kickStrategy = "random")
            )
        }
        assertEquals("validation_error", ex.code)
    }

    /** 合法基线请求（通过数值校验，仅目标字段变化）。 */
    private fun req(
        maxConcurrent: Int = 5,
        kickStrategy: String = "OLDEST"
    ): DevicePolicyUpdateReq = DevicePolicyUpdateReq(
        deviceType = "web",
        maxConcurrent = maxConcurrent,
        maxTotal = 10,
        kickStrategy = kickStrategy,
        idleTimeoutMinutes = 30,
        isEnabled = true
    )

    private companion object {
        private const val TENANT_ID = 202L
    }
}
