package net.uiam.authn.controller

import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.springframework.web.bind.annotation.PathVariable
import net.uiam.authn.controller.tenant.DevicePolicyController
import net.uiam.authn.domain.resp.DevicePolicyResp
import net.uiam.authn.domain.resp.UserDeviceResp
import net.uiam.authn.service.IDeviceManagementService
import net.uiam.core.domain.resp.MembershipResp
import net.uiam.core.service.identity.IMembershipBaseService
import net.uiam.core.service.system.ITenantBaseService
import kotlin.reflect.full.declaredFunctions
import kotlin.reflect.full.valueParameters

class DevicePolicyControllerUuidContractTest {

    @Test
    fun `device policy controller should resolve membership uuid before loading devices`() {
        val deviceManagementService = mock(IDeviceManagementService::class.java)
        val membershipBaseService = mock(IMembershipBaseService::class.java)
        val tenantBaseService = mock(ITenantBaseService::class.java)
        val controller = DevicePolicyController(
            deviceManagementService = deviceManagementService,
            membershipBaseService = membershipBaseService,
            tenantBaseService = tenantBaseService
        )
        val membershipUuid = "01972c34-7f9e-7a58-a887-888888888888"
        `when`(membershipBaseService.getByUuid(membershipUuid)).thenReturn(
            MembershipResp(
                id = membershipUuid,
                internalId = 101L,
                tenantId = "01972c34-7f9e-7a58-a887-222222222222",
                internalTenantId = 202L,
                spaceId = "01972c34-7f9e-7a58-a887-333333333333",
                internalSpaceId = 303L,
                username = "alice",
                memberType = "STANDARD",
                status = 1,
                isPrimary = true,
                createdAt = null,
                updatedAt = null
            )
        )
        `when`(deviceManagementService.getActiveDevices(101L)).thenReturn(
            listOf(
                UserDeviceResp(
                    id = "01972c34-7f9e-7a58-a887-999999999999",
                    internalId = 88L,
                    deviceType = DevicePolicyResp.DEVICE_TYPE_WEB,
                    deviceTypeName = "Web浏览器",
                    deviceName = "Chrome",
                    isCurrent = true,
                    lastActiveAt = null,
                    ipAddress = "127.0.0.1",
                    location = null,
                    createdAt = null,
                    updatedAt = null,
                    isRevoked = false,
                    revokedReason = null,
                    revokedAt = null,
                    deviceFingerprint = "fingerprint",
                    isTrusted = true
                )
            )
        )

        controller.getUserDevices(membershipUuid)

        verify(membershipBaseService).getByUuid(membershipUuid)
        verify(deviceManagementService).getActiveDevices(101L)
    }

    @Test
    fun `device policy controller path variables should match route names`() {
        val methods = DevicePolicyController::class.declaredFunctions.associateBy { it.name }

        listOf("getUserDevices", "revokeUserAllDevices", "revokeUserDevice").forEach { methodName ->
            val parameters = methods.getValue(methodName).valueParameters
            parameters.forEach { parameter ->
                val annotation = parameter.annotations.filterIsInstance<PathVariable>().firstOrNull() ?: return@forEach
                assertTrue(
                    annotation.name.isBlank() || annotation.name == parameter.name,
                    "PathVariable name for $methodName.${parameter.name} should be blank or match route variable"
                )
            }
        }
    }
}
