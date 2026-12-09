package net.uiam.authz.service

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.Mockito.`when`
import org.mockito.Mockito.mock
import net.uiam.authz.service.impl.PermissionExplanationService
import net.uiam.authz.service.impl.PermissionRecommendationService
import net.uiam.authz.service.impl.RoleChangeImpactService
import net.uiam.authz.service.impl.RoleSummaryGenerationService
import net.uiam.authz.controller.PermissionController
import net.uiam.authz.controller.tenant.RoleController
import net.uiam.authz.domain.req.AssignRoleReq
import net.uiam.authz.domain.req.BatchAssignRoleReq
import net.uiam.authz.domain.entity.RoleEntity
import net.uiam.authz.domain.enums.DataScopeEnum
import net.uiam.authz.domain.resp.RoleResp
import net.uiam.core.context.RequestContext
import net.uiam.core.service.identity.IMembershipBaseService
import java.time.OffsetDateTime
import kotlin.reflect.full.memberProperties
import kotlin.reflect.jvm.jvmErasure

class RoleUuidContractTest {

    @Test
    fun `RoleEntity should expose uuid property for external identifier`() {
        val propertyNames = RoleEntity::class.memberProperties.map { it.name }.toSet()

        assertTrue(propertyNames.contains("uuid"))
    }

    @Test
    fun `RoleResp should expose string ids for role and tenant`() {
        val properties = RoleResp::class.memberProperties.associateBy { it.name }

        assertEquals(String::class, properties.getValue("id").returnType.jvmErasure)
        assertEquals(String::class, properties.getValue("tenantId").returnType.jvmErasure)
    }

    @Test
    fun `role assignment requests should expose string role identifiers`() {
        val assignProperties = AssignRoleReq::class.memberProperties.associateBy { it.name }
        val batchProperties = BatchAssignRoleReq::class.memberProperties.associateBy { it.name }

        assertEquals(String::class, assignProperties.getValue("roleId").returnType.jvmErasure)
        assertEquals(String::class, assignProperties.getValue("spaceId").returnType.jvmErasure)
        assertEquals(String::class, batchProperties.getValue("roleId").returnType.jvmErasure)
        assertEquals(String::class, batchProperties.getValue("spaceId").returnType.jvmErasure)
    }

    @Test
    fun `RoleController should resolve role by uuid identifier`() {
        val roleService = mock(IRoleService::class.java)
        val membershipService = mock(IMembershipBaseService::class.java)
        val controller = RoleController(roleService, membershipService, mock(RoleSummaryGenerationService::class.java), mock(RoleChangeImpactService::class.java), org.mockito.Mockito.mock(net.uiam.core.repository.TenantRepository::class.java))
        val roleUuid = "0196f5d6-8d2c-7e4d-88c4-dfe4ee776111"

        `when`(roleService.getByUuid(roleUuid)).thenReturn(
            RoleResp(
                id = roleUuid,
                internalId = 1001L,
                tenantId = "0196f5d6-8d2c-7e4d-88c4-dfe4ee776222",
                internalTenantId = 2002L,
                name = "Tenant Admin",
                code = "tenant_admin",
                type = "BUILTIN",
                status = 1,
                sort = 0,
                dataScope = DataScopeEnum.ALL,
                dataScopeOrgIds = null,
                    isDefault = false,
                description = "Tenant administrator role",
                remark = null,
                createdAt = OffsetDateTime.now()
            )
        )

        RequestContext.setTenantId(2002L)
        val result = try {
            controller.getRole(roleUuid)
        } finally {
            RequestContext.clear()
        }

        assertNotNull(result)
        assertEquals(roleUuid, result.id)
    }

    @Test
    fun `PermissionController should accept uuid role identifier in hasRole endpoint`() {
        val permissionService = mock(IPermissionService::class.java)
        val controller = PermissionController(permissionService, mock(PermissionExplanationService::class.java), mock(PermissionRecommendationService::class.java))
        val roleUuid = "0196f5d6-8d2c-7e4d-88c4-dfe4ee776333"

        `when`(permissionService.hasRole(1001L, roleUuid)).thenReturn(true)

        val result = controller.hasRole("1001", roleUuid)

        assertTrue(result)
    }
}
