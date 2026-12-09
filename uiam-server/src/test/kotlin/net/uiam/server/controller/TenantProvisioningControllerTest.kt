package net.uiam.server.controller

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import org.springframework.security.access.prepost.PreAuthorize
import net.uiam.server.domain.req.TenantProvisionReq
import net.uiam.server.domain.resp.AdminSection
import net.uiam.server.domain.resp.TenantProvisionResp
import net.uiam.server.domain.resp.TenantSection
import net.uiam.server.service.TenantProvisioningService
import kotlin.reflect.full.findAnnotation

/**
 * TenantProvisioningController 测试（spec 2026-09-07 Task 7）：
 * 方法级 @PreAuthorize 存在性（provisioner 纵深防御第二层）+ 对 service 的委托正确性。
 */
class TenantProvisioningControllerTest {

    private val service = mock(TenantProvisioningService::class.java)
    private val controller = TenantProvisioningController(service)

    @Test
    fun `provision endpoint requires provisioner authorities`() {
        val annotation = TenantProvisioningController::provision.findAnnotation<PreAuthorize>()
        assertTrue(annotation != null && annotation.value.contains("ROLE_tenant_provisioner"))
    }

    @Test
    fun `provision delegates to service`() {
        val req = TenantProvisionReq(code = "crm-1", name = "t")
        `when`(service.provision(req)).thenReturn(
            TenantProvisionResp(TenantSection("u", "crm-1", "CREATED"))
        )
        assertEquals("CREATED", controller.provision(req).tenant.status)
    }

    @Test
    fun `bind admin endpoint requires provisioner authorities and delegates`() {
        val annotation = TenantProvisioningController::bindAdmin.findAnnotation<PreAuthorize>()
        assertTrue(annotation != null && annotation.value.contains("ROLE_tenant_provisioner"))
        val admin = TenantProvisionReq.AdminSpec(mode = "NEW", username = "admin", password = "Passw0rd!x")
        `when`(service.bindAdmin("tenant-uuid", admin)).thenReturn(
            AdminSection("mu", "admin", "CREATED")
        )
        assertEquals("CREATED", controller.bindAdmin("tenant-uuid", admin).status)
    }
}
