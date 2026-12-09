package net.uiam.core.controller.system

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import org.mockito.Mockito.`when`
import org.mockito.Mockito.mock
import net.uiam.core.domain.entity.TenantEntity
import net.uiam.core.domain.resp.TenantResp
import net.uiam.core.repository.TenantRepository
import net.uiam.core.service.authz.IRoleCheckService
import net.uiam.core.service.system.ITenantService
import net.uiam.core.service.user.ISpaceService
import kotlin.reflect.full.memberProperties
import kotlin.reflect.jvm.jvmErasure

class TenantUuidContractTest {

    @Test
    fun `TenantEntity should expose uuid property for external identifier`() {
        val propertyNames = TenantEntity::class.memberProperties.map { it.name }.toSet()

        org.junit.jupiter.api.Assertions.assertTrue(propertyNames.contains("uuid"))
    }

    @Test
    fun `TenantResp id should use string uuid contract`() {
        val idProperty = TenantResp::class.memberProperties.first { it.name == "id" }

        assertEquals(String::class, idProperty.returnType.jvmErasure)
    }

    @Test
    fun `getTenant should treat uuid path as tenant identifier instead of parsing long`() {
        val tenantService = mock(ITenantService::class.java)
        val spaceService = mock(ISpaceService::class.java)
        val roleCheckService = mock(IRoleCheckService::class.java)
        `when`(roleCheckService.isSystemAdmin()).thenReturn(true)

        val controller = TenantController(
            sysTenantService = tenantService,
            tenantRepository = mock(TenantRepository::class.java),
            spaceService = spaceService,
            roleCheckService = roleCheckService
        )

        val exception = assertThrows(NoSuchElementException::class.java) {
            controller.getTenant("0196f5d6-8d2c-7e4d-88c4-dfe4ee774001")
        }

        org.junit.jupiter.api.Assertions.assertTrue(exception.message!!.contains("租户不存在"))
    }
}
